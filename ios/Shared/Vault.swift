import Foundation

/// What only this phone knows: the aliases made here and the addresses confirmed here. The server keeps no list of
/// aliases, so this is the only place they are written down. One file, encrypted by iOS while the phone is locked,
/// left out of iCloud and device backups.
struct Vault: Codable, Equatable {
    var aliases: [Alias] = []
    var addresses: [Address] = []

    /// `forwardsTo` of a pull alias: its mail is not forwarded but kept encrypted for this phone to fetch.
    static let pull = "Pull"

    struct Alias: Codable, Equatable, Identifiable, Hashable {
        var id: String { address }
        var address: String
        var label: String
        var forwardsTo: String
        var isPull: Bool { forwardsTo == Vault.pull }
        var created: Date
    }

    struct Address: Codable, Equatable, Identifiable, Hashable {
        var id: String { email }
        var email: String
        /// Confirmed on the server; false while the confirmation email is on its way.
        var confirmed: Bool
        var requested: Date
    }

}

extension Vault {
    /// In the app group, so the widgets can show the list: same protection, same exclusion from backups. Builds
    /// without the app group keep it in the app's own folder.
    static var file: URL {
        let own = URL.applicationSupportDirectory.appending(path: "vault.json")
        guard let group = Identity.appGroup,
              let shared = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else {
            try? FileManager.default.createDirectory(at: own.deletingLastPathComponent(), withIntermediateDirectories: true)
            return own
        }
        let url = shared.appending(path: "vault.json")
        // Moved over once from where the first builds kept it
        if !FileManager.default.fileExists(atPath: url.path), FileManager.default.fileExists(atPath: own.path) {
            try? FileManager.default.moveItem(at: own, to: url)
        }
        return url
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
