import CryptoKit
import Foundation

/// Pull mail on this phone: fetched over SSH, decrypted here with the device key, deleted on the server. The app and
/// the notification extension share it through the app group.
///
/// The decrypted mails stay on this phone only: kept out of iCloud and device backups, readable once the phone has
/// been unlocked after a restart (the extension has to write while the phone is locked).
struct Inbox {
    struct Item: Codable, Equatable, Identifiable, Hashable {
        /// The server's ID, also the file name.
        var id: String
        var received: Date
        var from: String
        var subject: String
        /// The pull alias it came to.
        var alias: String
        var size: Int
        var read = false
    }

    let folder: URL

    static var shared: Inbox {
        let base = Identity.appGroup.flatMap { FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: $0) }
            ?? URL.applicationSupportDirectory
        return Inbox(folder: base.appending(path: "Pull", directoryHint: .isDirectory))
    }

    private var indexFile: URL { folder.appending(path: "index.json") }
    func file(_ id: String) -> URL { folder.appending(path: id + ".eml") }

    func prepare() throws {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
                                                attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
        var url = folder
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? url.setResourceValues(values)
    }

    /// Newest first.
    func items() -> [Item] {
        ((try? storedItems()) ?? []).sorted { $0.received > $1.received }
    }

    /// The index as written. Throws if it exists but can't be read, so a write never replaces it with less.
    private func storedItems() throws -> [Item] {
        guard FileManager.default.fileExists(atPath: indexFile.path) else { return [] }
        return try JSONDecoder.vault.decode([Item].self, from: Data(contentsOf: indexFile))
    }

    private func save(_ items: [Item]) throws {
        try JSONEncoder.vault.encode(items).write(to: indexFile, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    var unread: Int { items().filter { !$0.read }.count }

    func markRead(_ id: String) {
        try? locked {
            var list = try storedItems()
            guard let i = list.firstIndex(where: { $0.id == id }), !list[i].read else { return }
            list[i].read = true
            try save(list)
        }
    }

    func delete(_ ids: Set<String>) {
        try? locked {
            for id in ids { try? FileManager.default.removeItem(at: file(id)) }
            try save(try storedItems().filter { !ids.contains($0.id) })
        }
    }

    // MARK: Fetching

    enum SyncError: LocalizedError {
        case busy
        var errorDescription: String? { "Mail is being fetched already. Try again in a minute." }
    }

    /// Fetches everything waiting, decrypts it, then deletes it on the server. Returns the new items. Mail that is
    /// encrypted to another device's key is left on the server for that device. `busy` if another fetch (the app or
    /// the notification extension) is running.
    func sync(key: Curve25519.Signing.PrivateKey, timeout: TimeInterval) async throws -> [Item] {
        try prepare()
        let lock = try FileLock(folder.appending(path: ".lock"))
        guard lock.tryLock() else { throw SyncError.busy }
        defer { lock.unlock() }

        let work = folder.appending(path: ".fetch", directoryHint: .isDirectory)
        try? FileManager.default.removeItem(at: work)
        try FileManager.default.createDirectory(at: work, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: work) }
        let tarFile = work.appending(path: "pull.tar")
        FileManager.default.createFile(atPath: tarFile.path, contents: nil)
        let out = try FileHandle(forWritingTo: tarFile)
        let result: SSHResult
        do {
            result = try await SSHClient.run("pull", on: Server.endpoint, as: key, timeout: timeout, stdout: out)
        } catch SSHError.timeout {
            // What arrived until now is read; the rest comes with the next fetch
            result = SSHResult(stdout: "", stderr: "", status: 0)
        }
        try out.close()
        if result.status != 0 {
            if result.stderr.hasPrefix("a pull is already running") { throw SyncError.busy }
            throw Server.Refusal(message: result.text)
        }

        var known = Set(items().map(\.id))
        var fresh: [Item] = []
        var done: [String] = []
        let reader = try FileHandle(forReadingFrom: tarFile)
        defer { try? reader.close() }
        var tar = TarReader(reader)
        do {
            try tar.forEach { entry, read in
                // Out of time (the extension's 30 seconds, the app going to the background): stop cleanly, what is
                // saved so far is acknowledged below
                if Task.isCancelled { throw CancellationError() }
                guard entry.name.hasSuffix(".age") else { return }
                let id = String(entry.name.dropLast(4))
                guard id.count == 32, id.allSatisfy(\.isHexDigit) else { return }
                if known.contains(id) { done.append(id); return } // fetched before, the delete did not go through
                let sealed = work.appending(path: id + ".age")
                FileManager.default.createFile(atPath: sealed.path, contents: nil)
                let w = try FileHandle(forWritingTo: sealed)
                while let piece = try read() { try w.write(contentsOf: piece) }
                try w.close()

                let tmp = work.appending(path: id + ".eml")
                do {
                    try Age.decrypt(sealed, to: tmp, with: key)
                } catch {
                    // For another device's key, or damaged: it stays on the server
                    try? FileManager.default.removeItem(at: sealed)
                    return
                }
                try? FileManager.default.removeItem(at: sealed)
                // A file left by a fetch that was stopped before it got into the index: this copy replaces it
                try? FileManager.default.removeItem(at: file(id))
                try FileManager.default.moveItem(at: tmp, to: file(id))
                try (file(id) as NSURL).setResourceValue(URLFileProtection.completeUntilFirstUserAuthentication, forKey: .fileProtectionKey)
                let head = try Self.head(of: file(id))
                let mail = Mail.parseHeaders(head)
                let size = (try? FileManager.default.attributesOfItem(atPath: file(id).path)[.size] as? Int) ?? 0
                let item = Item(id: id, received: entry.modified, from: mail.from, subject: mail.subject,
                                alias: mail.alias ?? "", size: size)
                // Into the index at once: whatever stops this fetch, nothing decrypted is lost or hidden
                try locked {
                    let list = try storedItems()
                    if !list.contains(where: { $0.id == id }) { try save(list + [item]) }
                }
                fresh.append(item)
                known.insert(id)
                done.append(id)
            }
        } catch TarError.truncated {
            // Cut off by the timeout: keep what is complete
        } catch is CancellationError {
        }
        // Only now, with everything on disk, delete on the server. A failure here only means it comes again.
        for batch in stride(from: 0, to: done.count, by: 64).map({ Array(done[$0..<min($0 + 64, done.count)]) }) {
            _ = try? await SSHClient.run("ack " + batch.joined(separator: " "), on: Server.endpoint, as: key, timeout: 8)
        }
        return fresh.sorted { $0.received > $1.received }
    }

    /// The first 64 KiB: enough for the headers.
    static func head(of url: URL) throws -> Data {
        let h = try FileHandle(forReadingFrom: url)
        defer { try? h.close() }
        return try h.read(upToCount: 64 * 1024) ?? Data()
    }

    /// The index is written by the app and the extension: one at a time.
    private func locked(_ body: () throws -> Void) throws {
        try prepare()
        let lock = try FileLock(folder.appending(path: ".index.lock"))
        lock.lock()
        defer { lock.unlock() }
        try body()
    }
}

/// An advisory lock on a file, shared between the app and its extensions (flock).
final class FileLock {
    private let fd: Int32

    init(_ url: URL) throws {
        fd = open(url.path, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else { throw CocoaError(.fileWriteUnknown) }
    }

    deinit { close(fd) }

    func tryLock() -> Bool { flock(fd, LOCK_EX | LOCK_NB) == 0 }
    func lock() { flock(fd, LOCK_EX) }
    func unlock() { flock(fd, LOCK_UN) }
}

/// What the notification shows, chosen in the app. Kept in the app group, read by the extension.
enum PullSettings {
    enum Preview: String, CaseIterable, Identifiable {
        /// Sender and subject, decrypted on this phone.
        case full
        /// Only "New mail".
        case hidden
        var id: String { rawValue }
    }

    static var defaults: UserDefaults { Identity.appGroup.flatMap { UserDefaults(suiteName: $0) } ?? .standard }

    static var notify: Bool {
        get { defaults.bool(forKey: "pull.notify") }
        set { defaults.set(newValue, forKey: "pull.notify") }
    }

    static var preview: Preview {
        get { defaults.string(forKey: "pull.preview").flatMap(Preview.init) ?? .full }
        set { defaults.set(newValue.rawValue, forKey: "pull.preview") }
    }
}
