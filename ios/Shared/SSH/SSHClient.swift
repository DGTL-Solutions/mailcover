import CryptoKit
import Foundation
import Network

/// What one command printed and how it ended.
struct SSHResult: Sendable {
    var stdout: String
    var stderr: String
    var status: Int

    /// stdout on success, stderr otherwise: the server puts its answer where it belongs.
    var text: String { (status == 0 ? stdout : stderr).trimmingCharacters(in: .whitespacesAndNewlines) }
}

enum SSHError: LocalizedError {
    case unreachable(String)
    case closed
    case timeout
    case hostKey
    case refused
    case protocolError(String)

    var errorDescription: String? {
        switch self {
        case .unreachable(let why): "mailcover can't be reached right now. \(why)"
        case .closed: "The connection was closed. Please try again."
        case .timeout: "mailcover took too long to answer. Please try again."
        case .hostKey: "This server is not mailcover: its key does not match. Nothing was sent."
        case .refused: "The server did not accept this device's key."
        case .protocolError(let what): "Unexpected answer from the server (\(what))."
        }
    }
}

/// A minimal SSH client (RFC 4253, 4252, 4254) made only of Network.framework and CryptoKit: one connection, one
/// command, then it closes. It speaks exactly what the mailcover server offers and nothing older:
///   key exchange  mlkem768x25519-sha256 (post-quantum hybrid), curve25519-sha256
///   host key      ssh-ed25519, pinned: a server with another key is never sent anything
///   cipher        aes256-gcm@openssh.com
///   login         publickey, ssh-ed25519
final class SSHClient: @unchecked Sendable {
    struct Endpoint: Sendable {
        var host: String
        var port: UInt16 = 22
        /// Raw 32-byte ed25519 host keys that are accepted.
        var hostKeys: [Data]
    }

    private static let version = "SSH-2.0-mailcover_ios_1.0"
    private static let maxPacket = 256 * 1024

    private let endpoint: Endpoint
    private let identity: Curve25519.Signing.PrivateKey
    private let connection: NWConnection
    private let queue = DispatchQueue(label: "mailcover.ssh")

    private var inbox = Data()
    private var sendSeq: UInt32 = 0
    private var recvSeq: UInt32 = 0
    private var sendKey: SymmetricKey?
    private var recvKey: SymmetricKey?
    private var sendIV = Data()
    private var recvIV = Data()
    private var sessionID = Data()
    /// Where stdout goes when it is streamed (pull); nil collects it in the result.
    private var sink: FileHandle?

    init(endpoint: Endpoint, identity: Curve25519.Signing.PrivateKey) {
        self.endpoint = endpoint
        self.identity = identity
        let tcp = NWProtocolTCP.Options()
        tcp.connectionTimeout = 15
        tcp.noDelay = true
        connection = NWConnection(host: .init(endpoint.host), port: .init(rawValue: endpoint.port)!,
                                  using: NWParameters(tls: nil, tcp: tcp))
    }

    /// Runs one command and returns its output. Gives up after `timeout` seconds. With `stdout`, the command's output
    /// goes there as it arrives (any size, binary) and `SSHResult.stdout` stays empty.
    static func run(_ command: String, on endpoint: Endpoint, as identity: Curve25519.Signing.PrivateKey,
                    timeout: TimeInterval = 30, stdout: FileHandle? = nil) async throws -> SSHResult {
        let client = SSHClient(endpoint: endpoint, identity: identity)
        client.sink = stdout
        defer { client.connection.cancel() }
        return try await withThrowingTaskGroup(of: SSHResult.self) { group in
            group.addTask { try await client.exec(command) }
            group.addTask {
                try await Task.sleep(for: .seconds(timeout))
                throw SSHError.timeout
            }
            defer { group.cancelAll() }
            guard let result = try await group.next() else { throw SSHError.closed }
            client.connection.cancel()
            return result
        }
    }

    private func exec(_ command: String) async throws -> SSHResult {
        try await connect()
        try await handshake()
        try await authenticate()
        return try await session(command)
    }

    // MARK: Connection

    private func connect() async throws {
        let once = Once()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
                connection.stateUpdateHandler = { state in
                    switch state {
                    case .ready: once.run { c.resume() }
                    case .failed(let e): once.run { c.resume(throwing: SSHError.unreachable(e.localizedDescription)) }
                    case .waiting(let e): once.run { c.resume(throwing: SSHError.unreachable(e.localizedDescription)) }
                    case .cancelled: once.run { c.resume(throwing: SSHError.closed) }
                    default: break
                    }
                }
                connection.start(queue: queue)
            }
        } onCancel: { [connection] in connection.cancel() }
    }

    private func write(_ data: Data) async throws {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
            connection.send(content: data, completion: .contentProcessed { error in
                if let error { c.resume(throwing: SSHError.unreachable(error.localizedDescription)) } else { c.resume() }
            })
        }
    }

    private func fill(_ count: Int) async throws {
        while inbox.count < count {
            try Task.checkCancellation()
            let chunk: Data = try await withCheckedThrowingContinuation { c in
                connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, complete, error in
                    if let error { c.resume(throwing: SSHError.unreachable(error.localizedDescription)) }
                    else if let data, !data.isEmpty { c.resume(returning: data) }
                    else if complete { c.resume(throwing: SSHError.closed) }
                    else { c.resume(returning: Data()) }
                }
            }
            inbox.append(chunk)
        }
    }

    private func take(_ count: Int) -> Data {
        let head = Data(inbox.prefix(count))
        inbox = Data(inbox.dropFirst(count))
        return head
    }

    // MARK: Packets

    private func send(_ payload: Data) async throws {
        let block = sendKey == nil ? 8 : 16
        // Without a cipher the length field counts towards the block size, with AES-GCM it stays outside.
        let counted = (sendKey == nil ? 5 : 1) + payload.count
        var pad = block - counted % block
        if pad < 4 { pad += block }
        var body = Data([UInt8(pad)])
        body.append(payload)
        body.append(Self.random(pad))
        var header = WireWriter()
        header.uint32(UInt32(body.count))
        if let key = sendKey {
            let box = try AES.GCM.seal(body, using: key, nonce: AES.GCM.Nonce(data: sendIV), authenticating: header.data)
            Self.next(&sendIV)
            try await write(header.data + box.ciphertext + box.tag)
        } else {
            try await write(header.data + body)
        }
        sendSeq &+= 1
    }

    private func receivePacket() async throws -> Data {
        try await fill(4)
        let length = Int(inbox.prefix(4).reduce(UInt32(0)) { $0 << 8 | UInt32($1) })
        guard length >= 5, length <= Self.maxPacket else { throw SSHError.protocolError("packet size") }
        let tag = recvKey == nil ? 0 : 16
        try await fill(4 + length + tag)
        let packet = take(4 + length + tag)
        var body: Data
        if let key = recvKey {
            guard length % 16 == 0 else { throw SSHError.protocolError("packet size") }
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: recvIV), ciphertext: packet[4..<4 + length],
                                            tag: packet[(4 + length)...])
            do { body = try AES.GCM.open(box, using: key, authenticating: packet.prefix(4)) }
            catch { throw SSHError.protocolError("integrity") }
            Self.next(&recvIV)
        } else {
            body = Data(packet.dropFirst(4))
        }
        recvSeq &+= 1
        let pad = Int(body[body.startIndex])
        guard pad >= 4, pad < body.count else { throw SSHError.protocolError("padding") }
        return Data(body.dropFirst().dropLast(pad))
    }

    /// The next message that matters: transport chatter is handled here.
    private func receive() async throws -> (UInt8, WireReader) {
        while true {
            let payload = try await receivePacket()
            guard let type = payload.first else { throw SSHError.protocolError("empty message") }
            var r = WireReader(payload)
            _ = try r.byte()
            switch type {
            case 1: // DISCONNECT
                _ = try? r.uint32()
                throw SSHError.unreachable((try? r.text()) ?? "")
            case 2, 3, 4, 7: // IGNORE, UNIMPLEMENTED, DEBUG, EXT_INFO
                continue
            case 80: // GLOBAL_REQUEST, e.g. keepalive: decline
                _ = try r.text()
                if try r.bool() { try await send(Data([82])) }
                continue
            default:
                return (type, r)
            }
        }
    }

    private func expect(_ type: UInt8) async throws -> WireReader {
        let (got, r) = try await receive()
        guard got == type else { throw SSHError.protocolError("message \(got), expected \(type)") }
        return r
    }

    // MARK: Key exchange

    private enum Kex: String {
        case hybrid = "mlkem768x25519-sha256"
        case x25519 = "curve25519-sha256"
    }

    private func handshake() async throws {
        try await write(Data((Self.version + "\r\n").utf8))
        let serverVersion = try await readVersion()

        var w = WireWriter()
        w.byte(20)
        w.raw(Self.random(16))
        w.string(([Kex.hybrid, .x25519].map(\.rawValue) + ["ext-info-c", "kex-strict-c-v00@openssh.com"]).joined(separator: ","))
        w.string("ssh-ed25519")
        w.string("aes256-gcm@openssh.com")
        w.string("aes256-gcm@openssh.com")
        w.string("hmac-sha2-256")
        w.string("hmac-sha2-256")
        w.string("none")
        w.string("none")
        w.string("")
        w.string("")
        w.bool(false)
        w.uint32(0)
        let clientInit = w.data
        try await send(clientInit)

        let serverPayload = try await receivePacket()
        guard serverPayload.first == 20 else { throw SSHError.protocolError("no key exchange") }
        var r = WireReader(serverPayload)
        _ = try r.raw(17)
        let kexNames = try r.nameList()
        let hostKeyNames = try r.nameList()
        let ciphersOut = try r.nameList()
        let ciphersIn = try r.nameList()
        guard let kex = [Kex.hybrid, .x25519].first(where: { kexNames.contains($0.rawValue) }),
              hostKeyNames.contains("ssh-ed25519"),
              ciphersOut.contains("aes256-gcm@openssh.com"), ciphersIn.contains("aes256-gcm@openssh.com")
        else { throw SSHError.protocolError("no common algorithms") }
        let strict = kexNames.contains("kex-strict-s-v00@openssh.com")

        let x25519 = Curve25519.KeyAgreement.PrivateKey()
        let mlkem = kex == .hybrid ? try MLKEM768.PrivateKey() : nil
        let clientShare = (mlkem?.publicKey.rawRepresentation ?? Data()) + x25519.publicKey.rawRepresentation
        var init30 = WireWriter()
        init30.byte(30)
        init30.string(clientShare)
        try await send(init30.data)

        var reply = try await expect(31)
        let hostKeyBlob = try reply.string()
        let serverShare = try reply.string()
        let signatureBlob = try reply.string()

        // K: for the hybrid the hash of both secrets as a string, for X25519 the secret as an mpint
        let secret: Data
        var encodedK = WireWriter()
        if let mlkem {
            guard serverShare.count == 1088 + 32 else { throw SSHError.protocolError("key share") }
            let kem = try mlkem.decapsulate(serverShare.prefix(1088))
            let ecdh = try Self.agree(x25519, Data(serverShare.suffix(32)))
            secret = Data(SHA256.hash(data: kem.withUnsafeBytes { Data($0) } + ecdh))
            encodedK.string(secret)
        } else {
            guard serverShare.count == 32 else { throw SSHError.protocolError("key share") }
            secret = try Self.agree(x25519, serverShare)
            encodedK.mpint(secret)
        }

        var h = WireWriter()
        h.string(Self.version)
        h.string(serverVersion)
        h.string(clientInit)
        h.string(serverPayload)
        h.string(hostKeyBlob)
        h.string(clientShare)
        h.string(serverShare)
        h.raw(encodedK.data)
        let exchangeHash = Data(SHA256.hash(data: h.data))
        try verifyHost(hostKeyBlob, signatureBlob, exchangeHash)
        sessionID = exchangeHash

        let derive = { (letter: Character, count: Int) -> Data in
            var out = Data(SHA256.hash(data: encodedK.data + exchangeHash + Data(String(letter).utf8) + exchangeHash))
            while out.count < count { out += Data(SHA256.hash(data: encodedK.data + exchangeHash + out)) }
            return Data(out.prefix(count))
        }
        try await send(Data([21]))
        sendKey = SymmetricKey(data: derive("C", 32))
        sendIV = derive("A", 12)
        if strict { sendSeq = 0 }
        _ = try await expect(21)
        recvKey = SymmetricKey(data: derive("D", 32))
        recvIV = derive("B", 12)
        if strict { recvSeq = 0 }
    }

    private func readVersion() async throws -> String {
        // Lines before the version are allowed (RFC 4253, 4.2); at most a few, each short.
        for _ in 0..<16 {
            var line = Data()
            while line.last != 0x0A {
                try await fill(1)
                line.append(take(1))
                guard line.count <= 255 else { throw SSHError.protocolError("version line") }
            }
            let text = String(decoding: line, as: UTF8.self).trimmingCharacters(in: .newlines)
            if text.hasPrefix("SSH-2.0-") { return text }
        }
        throw SSHError.protocolError("no SSH server")
    }

    private func verifyHost(_ blob: Data, _ signature: Data, _ hash: Data) throws {
        var k = WireReader(blob)
        var s = WireReader(signature)
        guard try k.text() == "ssh-ed25519", try s.text() == "ssh-ed25519" else { throw SSHError.hostKey }
        let raw = try k.string()
        guard endpoint.hostKeys.contains(raw),
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: raw),
              key.isValidSignature(try s.string(), for: hash)
        else { throw SSHError.hostKey }
    }

    // MARK: Login and command

    private func authenticate() async throws {
        var service = WireWriter()
        service.byte(5)
        service.string("ssh-userauth")
        try await send(service.data)
        _ = try await expect(6)

        let user = "mailcover"
        let publicBlob = Self.publicKeyBlob(identity.publicKey)
        var signed = WireWriter()
        signed.string(sessionID)
        signed.byte(50)
        signed.string(user)
        signed.string("ssh-connection")
        signed.string("publickey")
        signed.bool(true)
        signed.string("ssh-ed25519")
        signed.string(publicBlob)
        var sig = WireWriter()
        sig.string("ssh-ed25519")
        sig.string(try identity.signature(for: signed.data))

        var request = WireWriter()
        request.raw(signed.data.dropFirst(4 + sessionID.count))
        request.string(sig.data)
        try await send(request.data)
        while true {
            let (type, _) = try await receive()
            switch type {
            case 52: return
            case 53: continue // banner
            case 51: throw SSHError.refused
            default: throw SSHError.protocolError("login \(type)")
            }
        }
    }

    private func session(_ command: String) async throws -> SSHResult {
        let window: UInt32 = 2 << 20
        var open = WireWriter()
        open.byte(90)
        open.string("session")
        open.uint32(0)
        open.uint32(window)
        open.uint32(32768)
        try await send(open.data)
        var confirm = try await expect(91)
        _ = try confirm.uint32()
        let channel = try confirm.uint32()

        var exec = WireWriter()
        exec.byte(98)
        exec.uint32(channel)
        exec.string("exec")
        exec.bool(true)
        exec.string(command)
        try await send(exec.data)

        var out = Data(), err = Data(), status = -1, unacked: UInt32 = 0
        loop: while true {
            var (type, r) = try await receive()
            switch type {
            case 99: continue // exec accepted
            case 100: throw SSHError.protocolError("command refused")
            case 93, 96: continue // window adjust, EOF
            case 94, 95:
                _ = try r.uint32()
                if type == 95 { _ = try r.uint32() }
                let data = try r.string()
                if type == 94, let sink {
                    do { try sink.write(contentsOf: data) } catch { throw SSHError.unreachable(error.localizedDescription) }
                } else if type == 94 { out += data } else { err += data }
                guard out.count + err.count <= 8 << 20 else { throw SSHError.protocolError("too much output") }
                unacked += UInt32(data.count)
                if unacked > window / 2 {
                    var adjust = WireWriter()
                    adjust.byte(93)
                    adjust.uint32(channel)
                    adjust.uint32(unacked)
                    try await send(adjust.data)
                    unacked = 0
                }
            case 98:
                _ = try r.uint32()
                let name = try r.text()
                let wantReply = try r.bool()
                if name == "exit-status" { status = Int(try r.uint32()) }
                if wantReply {
                    var no = WireWriter()
                    no.byte(100)
                    no.uint32(channel)
                    try await send(no.data)
                }
            case 97:
                var close = WireWriter()
                close.byte(97)
                close.uint32(channel)
                try? await send(close.data)
                break loop
            default:
                continue
            }
        }
        return SSHResult(stdout: String(decoding: out, as: UTF8.self), stderr: String(decoding: err, as: UTF8.self),
                         status: status)
    }

    // MARK: Helpers

    static func publicKeyBlob(_ key: Curve25519.Signing.PublicKey) -> Data {
        var w = WireWriter()
        w.string("ssh-ed25519")
        w.string(key.rawRepresentation)
        return w.data
    }

    /// The key as one line for authorized_keys and as OpenSSH prints it.
    static func authorizedKey(_ key: Curve25519.Signing.PublicKey) -> String {
        "ssh-ed25519 " + publicKeyBlob(key).base64EncodedString()
    }

    /// SHA256:… as `ssh-keygen -l` shows it.
    static func fingerprint(_ key: Curve25519.Signing.PublicKey) -> String {
        "SHA256:" + Data(SHA256.hash(data: publicKeyBlob(key))).base64EncodedString().replacingOccurrences(of: "=", with: "")
    }

    private static func agree(_ mine: Curve25519.KeyAgreement.PrivateKey, _ theirs: Data) throws -> Data {
        let shared = try mine.sharedSecretFromKeyAgreement(with: .init(rawRepresentation: theirs))
        let raw = shared.withUnsafeBytes { Data($0) }
        guard raw.contains(where: { $0 != 0 }) else { throw SSHError.protocolError("weak key share") }
        return raw
    }

    private static func random(_ n: Int) -> Data {
        var g = SystemRandomNumberGenerator()
        return Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &g) })
    }

    /// AES-GCM nonce for the next packet: the last 8 bytes count up (RFC 5647, 7.1).
    private static func next(_ iv: inout Data) {
        var i = iv.endIndex - 1
        while i >= iv.endIndex - 8 {
            iv[i] &+= 1
            if iv[i] != 0 { break }
            i -= 1
        }
    }
}

/// Runs a closure at most once, from any thread: continuations must be resumed exactly once.
private final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false

    func run(_ body: () -> Void) {
        lock.lock()
        defer { lock.unlock() }
        guard !done else { return }
        done = true
        body()
    }
}
