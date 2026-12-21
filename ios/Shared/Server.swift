import CryptoKit
import Foundation

/// The mailcover server and the answers of its commands. The texts are the same ones the terminal shows; this turns
/// them into values.
enum Server {
    static let host = "ssh.mailcover.de"
    static let domain = "mailcover.de"
    /// The HTTPS API that password managers call with a token (docs/design.md, section 18).
    static let api = "https://api.mailcover.de"
    /// The server's ed25519 host key. A server with another key is never sent anything (SSHClient). A new key needs
    /// an app update, the old one stays listed until every server has moved.
    static let endpoint = SSHClient.Endpoint(host: host, hostKeys: [
        Data(base64Encoded: "AAAAC3NzaC1lZDI1NTE5AAAAIBtBZhiUpf0D6LOA0RCynJc/O+W/moSdIoCTUO8k4i2p")!.suffix(32),
    ].map { Data($0) })

    /// Runs one command with this device's key. A refusal of the server is thrown as `Server.Refusal` with its text.
    static func run(_ command: String) async throws -> String {
        let result = try await SSHClient.run(command, on: endpoint, as: try Identity.key())
        guard result.status == 0 else { throw Refusal(message: result.text) }
        return result.text
    }

    struct Refusal: LocalizedError, Equatable {
        var message: String
        var errorDescription: String? {
            // The server's own texts point to its commands (e.g. "buy more: buy 100"); the app names only the fact.
            var text = Substring(message)
            for cut in [". ", ":", ", buy"] {
                if let r = text.range(of: cut) { text = text[..<r.lowerBound] }
            }
            return text.prefix(1).uppercased() + text.dropFirst() + "."
        }
        var noAccount: Bool { message.hasPrefix("no account") }
        var notPaid: Bool { message.hasPrefix("not paid yet") }
        var unknownAlias: Bool { message.hasPrefix("unknown alias") }
    }

    struct Status: Equatable {
        var credits = 0
        var addresses = 0
        var maxAddresses = 3
        var devices = 0
        var maxDevices = 8
        var pullUntil: String?
        /// Mails waiting on the server for pickup.
        var pullWaiting = 0
        var pullKey: PullKey = .none
    }

    /// Pull is paid for today or later ("until" is the last paid day, UTC).
    static func pullActive(_ s: Status, now: Date = .now) -> Bool {
        guard let until = s.pullUntil else { return false }
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "UTC")
        f.dateFormat = "yyyy-MM-dd"
        guard let day = f.date(from: until.trimmingCharacters(in: .whitespaces)) else { return false }
        return now < day.addingTimeInterval(86400)
    }

    /// Which device can read pull mail: the one whose key new pull mail is encrypted to.
    enum PullKey: Equatable {
        case thisDevice
        case otherDevice
        /// None: new pull mail waits at the sender until a device takes the key.
        case none
    }

    struct Confirmation: Equatable {
        var to: String
        var subject: String
    }

    struct Device: Equatable, Identifiable {
        var id: Int { number }
        var number: Int
        var label: String
        var current: Bool
        /// An API token for a password manager, not a phone or computer.
        var token = false
    }

    // MARK: Parsing

    /// credits:   19 / addresses: 1 of 3 confirmed / devices:   1 of 8 / pull: until 2027-12-01, …
    static func parseStatus(_ text: String) -> Status {
        var s = Status()
        var holder: PullKey = .otherDevice
        for line in text.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("this device holds the pull key") { holder = .thisDevice; continue }
            if trimmed.hasPrefix("no pull key") { holder = .none; continue }
            let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count == 2 else { continue }
            let numbers = parts[1].split(whereSeparator: { !$0.isNumber }).compactMap { Int($0) }
            switch parts[0] {
            case "credits": s.credits = numbers.first ?? 0
            case "addresses" where numbers.count >= 2: (s.addresses, s.maxAddresses) = (numbers[0], numbers[1])
            case "devices" where numbers.count >= 2: (s.devices, s.maxDevices) = (numbers[0], numbers[1])
            case "pull":
                s.pullUntil = parts[1].split(separator: ",").first.map { $0.replacingOccurrences(of: "until ", with: "") }
                if let waiting = parts[1].split(separator: ",").dropFirst().first {
                    s.pullWaiting = waiting.split(whereSeparator: { !$0.isNumber }).compactMap { Int($0) }.first ?? 0
                }
            default: break
            }
        }
        if s.pullUntil != nil { s.pullKey = holder }
        return s
    }

    static func parseConfirmation(_ text: String) -> Confirmation? {
        func field(_ name: String) -> String? {
            text.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
                .first { $0.hasPrefix(name + ":") }
                .map { $0.dropFirst(name.count + 1).trimmingCharacters(in: .whitespaces) }
        }
        guard let to = field("to"), to.hasPrefix("v-"), let subject = field("subject") else { return nil }
        return Confirmation(to: to, subject: subject)
    }

    /// "On the new device, within 10 minutes:\n  ssh host link abcd-efgh"
    static func parseLinkCode(_ text: String) -> String? {
        text.split(whereSeparator: \.isWhitespace).last.map(String.init)
    }

    /// "1  0a1b2c3d  (this device)", "2  4e5f6a7b  (API token)"
    static func parseDevices(_ text: String) -> [Device] {
        text.split(separator: "\n").compactMap { line in
            let f = line.split(separator: " ", omittingEmptySubsequences: true)
            guard f.count >= 2, let n = Int(f[0]) else { return nil }
            return Device(number: n, label: String(f[1]), current: line.contains("(this device)"), token: line.contains("(API token)"))
        }
    }

    /// The token the server printed (stdout holds only the token), or nil if the answer is something else.
    static func parseToken(_ text: String) -> String? {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return t.hasPrefix("mct1_") && t.count > 40 && t.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "-") }) ? t : nil
    }

    /// The alias the server printed, or nil if the answer is something else.
    static func parseAlias(_ text: String) -> String? {
        let a = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return a.hasSuffix("@" + domain) && !a.contains(" ") ? a : nil
    }

    /// A plain check before anything goes to the server.
    static func looksLikeEmail(_ s: String) -> Bool {
        let parts = s.split(separator: "@", omittingEmptySubsequences: false)
        return parts.count == 2 && !parts[0].isEmpty && parts[1].contains(".") && !s.contains(" ")
            && !parts[1].hasPrefix(".") && !parts[1].hasSuffix(".") && s.count <= 254
            && s.allSatisfy { $0.isASCII && !$0.isWhitespace && $0 != "\"" }
    }
}
