import Foundation

/// What only this phone knows: the aliases made here, the addresses confirmed here and the vouchers bought here.
/// The server keeps no list of aliases and can't show a voucher twice, so this is the only place they are written
/// down. One file, encrypted by iOS while the phone is locked, left out of iCloud and device backups.
struct Vault: Codable, Equatable {
    var aliases: [Alias] = []
    var addresses: [Address] = []
    var vouchers: [Voucher] = []

    struct Alias: Codable, Equatable, Identifiable, Hashable {
        var id: String { address }
        var address: String
        var label: String
        var forwardsTo: String
        var created: Date
    }

    struct Address: Codable, Equatable, Identifiable, Hashable {
        var id: String { email }
        var email: String
        /// Confirmed on the server; false while the confirmation email is on its way.
        var confirmed: Bool
        var requested: Date
    }

    struct Voucher: Codable, Equatable, Identifiable, Hashable {
        var id: String { code }
        var code: String
        var package: String
        var xmr: String
        var moneroAddress: String
        var created: Date
        var redeemed: Bool = false
    }
}

extension Vault {
    static var file: URL {
        let dir = URL.applicationSupportDirectory
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appending(path: "vault.json")
    }

    static func load(from url: URL = file) -> Vault {
        guard let data = try? Data(contentsOf: url) else { return Vault() }
        return (try? JSONDecoder.vault.decode(Vault.self, from: data)) ?? Vault()
    }

    func save(to url: URL = file) throws {
        try JSONEncoder.vault.encode(self).write(to: url, options: [.atomic, .completeFileProtectionUnlessOpen])
        var u = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? u.setResourceValues(values)
    }

    /// Plain text for the share sheet: everything a person needs to keep a copy elsewhere.
    var export: String {
        var lines = ["mailcover", ""]
        if !aliases.isEmpty {
            lines.append("Aliases")
            lines += aliases.map { "\($0.address)  \($0.label.isEmpty ? "" : $0.label + "  ")→ \($0.forwardsTo)" }
            lines.append("")
        }
        let open = vouchers.filter { !$0.redeemed }
        if !open.isEmpty {
            lines.append("Vouchers not redeemed yet")
            lines += open.map { "\($0.code)  (\($0.package) aliases)" }
        }
        return lines.joined(separator: "\n")
    }
}

extension JSONEncoder {
    static let vault: JSONEncoder = {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        e.outputFormatting = [.prettyPrinted, .sortedKeys]
        return e
    }()
}

extension JSONDecoder {
    static let vault: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }()
}
