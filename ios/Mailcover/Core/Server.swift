import CryptoKit
import Foundation

/// The mailcover server and the answers of its commands. The texts are the same ones the terminal shows; this turns
/// them into values.
enum Server {
    static let host = "ssh.mailcover.de"
    static let domain = "mailcover.de"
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
        var errorDescription: String? { message.prefix(1).uppercased() + message.dropFirst() }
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
    }

    struct Quote: Equatable {
        var voucher: String
        var xmr: String
        var address: String
        var uri: String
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
    }

    // MARK: Parsing

    /// credits:   19 / addresses: 1 of 3 confirmed / devices:   1 of 8 / pull: until 2027-12-01, …
    static func parseStatus(_ text: String) -> Status {
        var s = Status()
        for line in text.split(separator: "\n") {
            let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count == 2 else { continue }
            let numbers = parts[1].split(whereSeparator: { !$0.isNumber }).compactMap { Int($0) }
            switch parts[0] {
            case "credits": s.credits = numbers.first ?? 0
            case "addresses" where numbers.count >= 2: (s.addresses, s.maxAddresses) = (numbers[0], numbers[1])
            case "devices" where numbers.count >= 2: (s.devices, s.maxDevices) = (numbers[0], numbers[1])
            case "pull":
                s.pullUntil = parts[1].split(separator: ",").first.map { $0.replacingOccurrences(of: "until ", with: "") }
            default: break
            }
        }
        return s
    }

    static func parseQuote(_ text: String) -> Quote? {
        func field(_ name: String) -> String? {
            text.split(separator: "\n").first { $0.hasPrefix(name + ":") }
                .flatMap { $0.dropFirst(name.count + 1).split(separator: " ").first.map(String.init) }
        }
        guard let voucher = field("voucher"), let xmr = field("amount"), let address = field("address"),
              let uri = field("wallet"), uri.hasPrefix("monero:")
        else { return nil }
        return Quote(voucher: voucher, xmr: xmr, address: address, uri: uri)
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

    /// "1  0a1b2c3d  (this device)"
    static func parseDevices(_ text: String) -> [Device] {
        text.split(separator: "\n").compactMap { line in
            let f = line.split(separator: " ", omittingEmptySubsequences: true)
            guard f.count >= 2, let n = Int(f[0]) else { return nil }
            return Device(number: n, label: String(f[1]), current: line.contains("(this device)"))
        }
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
