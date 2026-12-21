import CryptoKit
import Foundation

/// Decrypts age files (age-encryption.org/v1) for an ssh-ed25519 recipient: the format pull mail is stored in on the
/// server (internal/agecrypt, docs/design.md section 17). Only decryption, only this one recipient type, made of
/// CryptoKit. It reads and writes in 64 KiB chunks, so a 25 MB mail fits in a notification extension's memory.
enum Age {
    enum Failure: Error, Equatable {
        /// Not an age file, or damaged.
        case format
        /// Encrypted to another key: another device holds the pull key.
        case notForThisKey
        /// The file was changed or cut short.
        case integrity
    }

    private static let intro = Data("age-encryption.org/v1\n".utf8)
    private static let label = "age-encryption.org/v1/ssh-ed25519"
    private static let chunk = 64 * 1024
    private static let tagSize = 16

    /// Decrypts `input` into `output` (created or replaced). On failure `output` may hold a part and should be removed.
    static func decrypt(_ input: URL, to output: URL, with key: Curve25519.Signing.PrivateKey) throws {
        let reader = try FileHandle(forReadingFrom: input)
        defer { try? reader.close() }
        FileManager.default.createFile(atPath: output.path, contents: nil)
        let writer = try FileHandle(forWritingTo: output)
        defer { try? writer.close() }
        try writer.truncate(atOffset: 0)
        try decrypt(read: { try reader.read(upToCount: $0) ?? Data() }, write: { try writer.write(contentsOf: $0) }, with: key)
        try writer.synchronize()
    }

    /// Decrypts data held in memory (tests, small files).
    static func decrypt(_ data: Data, with key: Curve25519.Signing.PrivateKey) throws -> Data {
        var rest = data[...]
        var out = Data()
        try decrypt(read: { n in
            let piece = rest.prefix(n)
            rest = rest.dropFirst(piece.count)
            return Data(piece)
        }, write: { out.append($0) }, with: key)
        return out
    }

    private static func decrypt(read: (Int) throws -> Data, write: (Data) throws -> Void,
                                with key: Curve25519.Signing.PrivateKey) throws {
        // The header is short: a few lines. Read it in small pieces, keep what follows for the payload.
        var buffer = Data()
        var headerEnd: Int?
        while headerEnd == nil {
            let more = try read(4096)
            guard !more.isEmpty else { throw Failure.format }
            buffer.append(more)
            guard buffer.count <= 64 * 1024 else { throw Failure.format }
            headerEnd = macLineEnd(buffer)
        }
        let fileKey = try unwrap(header: Data(buffer.prefix(headerEnd!)), key: key)
        var payload = Data(buffer.dropFirst(headerEnd!))

        while payload.count < 16 {
            let more = try read(16 - payload.count)
            guard !more.isEmpty else { throw Failure.integrity }
            payload.append(more)
        }
        let nonce = payload.prefix(16)
        let streamKey = SymmetricKey(data: hkdf(fileKey, salt: Data(nonce), info: "payload"))
        payload = Data(payload.dropFirst(16))

        // Every chunk is 64 KiB + tag, the last one is shorter (or full) and is marked as last in its nonce. Whether a
        // chunk is the last is known only once the next read comes back empty: read one byte ahead.
        let size = chunk + tagSize
        var counter: UInt64 = 0
        var done = false
        while !done {
            while payload.count < size + 1 {
                let more = try read(size + 1 - payload.count)
                if more.isEmpty { break }
                payload.append(more)
            }
            let last = payload.count <= size
            let sealed = payload.prefix(size)
            payload = Data(payload.dropFirst(sealed.count))
            guard sealed.count >= tagSize, last || sealed.count == size else { throw Failure.integrity }
            // An empty chunk is only allowed as the whole (empty) payload
            if sealed.count == tagSize, counter > 0 { throw Failure.integrity }
            var n = Data(count: 12)
            withUnsafeBytes(of: counter.bigEndian) { n.replaceSubrange(3..<11, with: $0) }
            n[11] = last ? 1 : 0
            do {
                let box = try ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: n), ciphertext: sealed.dropLast(tagSize),
                                                   tag: sealed.suffix(tagSize))
                try write(try ChaChaPoly.open(box, using: streamKey))
            } catch let f as Failure {
                throw f
            } catch {
                throw Failure.integrity
            }
            counter += 1
            done = last
        }
    }

    /// Index just past the "--- <mac>\n" line, or nil if it is not complete yet.
    private static func macLineEnd(_ data: Data) -> Int? {
        var start = data.startIndex
        while let nl = data[start...].firstIndex(of: 0x0A) {
            if data[start...].starts(with: Data("--- ".utf8)) { return nl + 1 - data.startIndex }
            start = nl + 1
        }
        return nil
    }

    /// Finds the stanza for this key, unwraps the file key and checks the header MAC.
    private static func unwrap(header: Data, key: Curve25519.Signing.PrivateKey) throws -> Data {
        guard header.starts(with: intro) else { throw Failure.format }
        let text = String(decoding: header, as: UTF8.self)
        var lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        lines.removeLast() // after the final newline
        guard lines.count >= 2, let macLine = lines.last, macLine.hasPrefix("--- ") else { throw Failure.format }

        let wire = sshWire(key.publicKey)
        let tag = rawBase64(Data(SHA256.hash(data: wire).prefix(4)))
        let seedHash = Data(SHA512.hash(data: key.rawRepresentation))
        let scalar = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: seedHash.prefix(32))
        let ourX25519 = scalar.publicKey.rawRepresentation

        var fileKey: Data?
        var i = 1
        while i < lines.count - 1 {
            let line = lines[i]
            guard line.hasPrefix("-> ") else { throw Failure.format }
            let args = line.dropFirst(3).split(separator: " ", omittingEmptySubsequences: false).map(String.init)
            var body = ""
            i += 1
            while true {
                guard i < lines.count - 1, lines[i].count <= 64 else { throw Failure.format }
                body += lines[i]
                i += 1
                if lines[i - 1].count < 64 { break }
            }
            if fileKey == nil, args.count == 3, args[0] == "ssh-ed25519", args[1] == tag {
                fileKey = try unwrapEd25519(share: args[2], body: body, scalar: scalar, ours: ourX25519, wire: wire)
            }
        }
        guard let fileKey else { throw Failure.notForThisKey }
        guard let mac = rawBase64(macLine.dropFirst(4)) else { throw Failure.format }
        let macKey = SymmetricKey(data: hkdf(fileKey, salt: Data(), info: "header"))
        let headerToMac = Data(header.prefix(header.count - macLine.utf8.count - 1 + 3))
        guard HMAC<SHA256>.isValidAuthenticationCode(mac, authenticating: headerToMac, using: macKey) else {
            throw Failure.integrity
        }
        return fileKey
    }

    private static func unwrapEd25519(share: String, body: String, scalar: Curve25519.KeyAgreement.PrivateKey,
                                      ours: Data, wire: Data) throws -> Data {
        guard let theirShare = rawBase64(share), theirShare.count == 32,
              let wrapped = rawBase64(body), wrapped.count == 16 + tagSize else { throw Failure.format }
        do {
            let shared = try scalar.sharedSecretFromKeyAgreement(with: .init(rawRepresentation: theirShare))
                .withUnsafeBytes { Data($0) }
            let tweak = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: hkdf(Data(), salt: wire, info: label))
            let tweaked = try tweak.sharedSecretFromKeyAgreement(with: .init(rawRepresentation: shared)).withUnsafeBytes { Data($0) }
            guard tweaked.contains(where: { $0 != 0 }) else { throw Failure.notForThisKey }
            let wrapKey = SymmetricKey(data: hkdf(tweaked, salt: theirShare + ours, info: label))
            let box = try ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: Data(count: 12)), ciphertext: wrapped.prefix(16),
                                               tag: wrapped.suffix(tagSize))
            return try ChaChaPoly.open(box, using: wrapKey)
        } catch {
            // A stanza with our tag that does not open: a key with the same 4-byte tag, or damage
            throw Failure.notForThisKey
        }
    }

    /// HKDF-SHA256 with one 32-byte block, as age uses it.
    static func hkdf(_ ikm: Data, salt: Data, info: String) -> Data {
        let prk = Data(HMAC<SHA256>.authenticationCode(for: ikm, using: SymmetricKey(data: salt)))
        var block = Data(info.utf8)
        block.append(1)
        return Data(HMAC<SHA256>.authenticationCode(for: block, using: SymmetricKey(data: prk)))
    }

    static func sshWire(_ key: Curve25519.Signing.PublicKey) -> Data {
        var w = WireWriter()
        w.string("ssh-ed25519")
        w.string(key.rawRepresentation)
        return w.data
    }

    private static func rawBase64(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "=", with: "")
    }

    /// Base64 without padding, as age writes it. Padding or other characters are refused, as age does.
    private static func rawBase64<S: StringProtocol>(_ s: S) -> Data? {
        guard !s.contains("="), s.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "+" || $0 == "/") }) else {
            return nil
        }
        let padded = String(s) + String(repeating: "=", count: (4 - s.count % 4) % 4)
        return Data(base64Encoded: padded)
    }
}
