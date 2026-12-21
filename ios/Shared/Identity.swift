import CryptoKit
import Foundation
import Security

/// The device's SSH key: it is the account. Made on first use, kept in the keychain of this device only (never in
/// iCloud Keychain or a backup), so the account can't be taken along by anyone who gets hold of a backup. A new
/// phone joins with "Link a device" instead.
///
/// The key sits in the app group `group.<bundle ID>` when the signature grants it: unlike the team's keychain group,
/// the app group moves along when the app is transferred to another developer account, and the account stays.
enum Identity {
    private static let account = "ssh-ed25519"
    /// The app's bundle ID, also in its extensions (MailcoverAppBundle in their Info.plist), so they find the same key.
    private static let service = Bundle.main.object(forInfoDictionaryKey: "MailcoverAppBundle") as? String
        ?? Bundle.main.bundleIdentifier ?? "de.mailcover.app"
    static let appGroup = Bundle.main.object(forInfoDictionaryKey: "MailcoverAppGroup") as? String

    /// The key, made if there is none yet.
    static func key() throws -> Curve25519.Signing.PrivateKey {
        if let raw = read() { return try Curve25519.Signing.PrivateKey(rawRepresentation: raw) }
        let key = Curve25519.Signing.PrivateKey()
        try store(key.rawRepresentation)
        return key
    }

    /// The key if there is one, never a new one: for the extensions, which must not start an account of their own.
    static func existingKey() throws -> Curve25519.Signing.PrivateKey {
        guard let raw = read() else { throw IdentityError.missing }
        return try Curve25519.Signing.PrivateKey(rawRepresentation: raw)
    }

    static var exists: Bool { read() != nil }

    /// Forgets the key. The account stays on the server for the other devices, if any.
    static func delete() {
        SecItemDelete(query() as CFDictionary)
    }

    private static let group: String? = {
        guard let appGroup, !appGroup.isEmpty else { return nil }
        var probe = base("group-probe")
        probe[kSecAttrAccessGroup as String] = appGroup
        var item = probe
        item[kSecValueData as String] = Data()
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess || status == errSecDuplicateItem else { return nil }
        SecItemDelete(probe as CFDictionary)
        return appGroup
    }()

    private static func base(_ name: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: name,
         kSecAttrSynchronizable as String: false]
    }

    private static func query() -> [String: Any] {
        var q = base(account)
        if let group { q[kSecAttrAccessGroup as String] = group }
        return q
    }

    private static func read() -> Data? {
        var q = query()
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &result) == errSecSuccess, let data = result as? Data, data.count == 32
        else { return nil }
        return data
    }

    private static func store(_ raw: Data) throws {
        var item = query()
        item[kSecValueData as String] = raw
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw IdentityError.keychain(status) }
    }
}

enum IdentityError: LocalizedError {
    case keychain(OSStatus)
    case missing

    var errorDescription: String? {
        switch self {
        case .keychain(let status): "The key could not be saved in the keychain (\(status))."
        case .missing: "This device has no key yet."
        }
    }
}
