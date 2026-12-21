import CryptoKit
import Foundation
import Testing
@testable import Mailcover

/// The fixtures were written by the server's own code (internal/agecrypt, archive/tar): what the phone reads here is
/// exactly what `ssh … pull` delivers.
struct PullTests {
    private let key = try! Curve25519.Signing.PrivateKey(rawRepresentation: Data((1...32).map { UInt8($0) }))

    private final class Marker {}

    private func fixture(_ name: String) throws -> URL {
        try #require(Bundle(for: Marker.self).url(forResource: name, withExtension: nil))
    }

    private func pattern(_ n: Int) -> Data { Data((0..<n).map { UInt8(truncatingIfNeeded: $0 * 7 + 3) }) }

    @Test func ageDecryptsServerFiles() throws {
        for n in [0, 5, 65536, 2 * 65536 + 100] {
            let data = try Data(contentsOf: fixture("plain-\(n).age"))
            #expect(try Age.decrypt(data, with: key) == pattern(n), "size \(n)")
            // The same through files, as the inbox does it
            let out = URL.temporaryDirectory.appending(path: UUID().uuidString)
            try Age.decrypt(fixture("plain-\(n).age"), to: out, with: key)
            #expect(try Data(contentsOf: out) == pattern(n))
            try? FileManager.default.removeItem(at: out)
        }
    }

    @Test func ageRefusesOtherKeysAndDamage() throws {
        let other = try Data(contentsOf: fixture("other-key.age"))
        #expect(throws: Age.Failure.notForThisKey) { try Age.decrypt(other, with: self.key) }
        let good = try Data(contentsOf: fixture("plain-65536.age"))
        // A flipped payload byte, a cut-off end, a lost final chunk, a changed header: never plaintext
        var flipped = good
        flipped[flipped.count - 40] ^= 1
        #expect(throws: (any Error).self) { try Age.decrypt(flipped, with: key) }
        #expect(throws: (any Error).self) { try Age.decrypt(good.prefix(good.count - 1), with: key) }
        #expect(throws: (any Error).self) { try Age.decrypt(good.prefix(good.count - 17), with: key) }
        var header = good
        let i = try #require(header.firstIndex(of: UInt8(ascii: "-")))
        header[i + 30] ^= 1
        #expect(throws: (any Error).self) { try Age.decrypt(header, with: key) }
        #expect(throws: (any Error).self) { try Age.decrypt(Data("not age".utf8), with: key) }
    }

    @Test func tarAsTheServerWritesIt() throws {
        let handle = try FileHandle(forReadingFrom: fixture("pull.tar"))
        defer { try? handle.close() }
        var reader = TarReader(handle)
        var seen: [(String, Int, Date, Data)] = []
        try reader.forEach { entry, read in
            var data = Data()
            while let piece = try read() { data.append(piece) }
            seen.append((entry.name, entry.size, entry.modified, data))
        }
        #expect(seen.map(\.0) == ["00000000000000000000000000000001.age", "00000000000000000000000000000002.age",
                                   "00000000000000000000000000000003.age"])
        #expect(seen.map(\.1) == seen.map(\.3.count))
        #expect(seen[0].2 == ISO8601DateFormatter().date(from: "2026-12-21T10:00:00Z"))
        let mail = Mail.parseHeaders(try Age.decrypt(seen[0].3, with: key))
        #expect(mail.sender == "Jürgen Müller")
        #expect(mail.alias == "p7kq@mailcover.de")
        #expect(try Age.decrypt(seen[1].3, with: key) == pattern(65536))
    }

    @Test func tarCutShortKeepsCompleteEntries() throws {
        let full = try Data(contentsOf: fixture("pull.tar"))
        let cut = URL.temporaryDirectory.appending(path: UUID().uuidString)
        try full.prefix(5000).write(to: cut)
        defer { try? FileManager.default.removeItem(at: cut) }
        let handle = try FileHandle(forReadingFrom: cut)
        defer { try? handle.close() }
        var reader = TarReader(handle)
        var names: [String] = []
        #expect(throws: (any Error).self) {
            try reader.forEach { entry, read in
                while try read() != nil {}
                names.append(entry.name)
            }
        }
        #expect(names == ["00000000000000000000000000000001.age"])
    }

    @Test func mIME() throws {
        let raw = """
        From: "Anna Muster" <anna@example.org>\r
        Subject: =?iso-8859-1?Q?Gr=FC=DFe?= =?utf-8?B?IGF1cyBCZXJsaW4=?=\r
        X-Mailcover-Alias: p7kq@mailcover.de\r
        Date: Mon, 21 Dec 2026 09:12:00 +0100 (CET)\r
        Content-Type: multipart/mixed; boundary="outer"\r
        \r
        preamble\r
        --outer\r
        Content-Type: multipart/alternative;\r
         boundary=inner\r
        \r
        --inner\r
        Content-Type: text/plain; charset=utf-8\r
        Content-Transfer-Encoding: quoted-printable\r
        \r
        Sch=C3=B6ne Gr=C3=BC=C3=9Fe, a long line that is=\r
         soft-wrapped\r
        --inner\r
        Content-Type: text/html; charset=utf-8\r
        \r
        <p>Hi <img src="https://tracker.example/p.gif"></p>\r
        --inner--\r
        --outer\r
        Content-Type: application/pdf; name="x.pdf"\r
        Content-Disposition: attachment; filename*=utf-8''Rechnung%20M%C3%A4rz.pdf\r
        Content-Transfer-Encoding: base64\r
        \r
        JVBERi0x\r
        LjQK\r
        --outer--\r
        epilogue\r

        """
        let mail = Mail.parse(Data(raw.utf8))
        #expect(mail.subject == "Grüße aus Berlin")
        #expect(mail.sender == "Anna Muster")
        #expect(mail.alias == "p7kq@mailcover.de")
        #expect(mail.text == "Schöne Grüße, a long line that is soft-wrapped")
        #expect(mail.html?.contains("<p>Hi") == true)
        #expect(mail.attachments.count == 1)
        #expect(mail.attachments.first?.name == "Rechnung März.pdf")
        #expect(mail.attachments.first?.data == Data("%PDF-1.4\n".utf8))
        #expect(mail.date == ISO8601DateFormatter().date(from: "2026-12-21T08:12:00Z"))
        #expect(MailView.plain("<p>A&amp;B</p><script>x()</script><div>C</div>") == "A&B\nC")
    }

    @Test func mIMEWithoutStructure() {
        // Bare LF, no Content-Type, Latin-1 bytes: still readable
        var data = Data("Subject: plain\nFrom: x@example.org\n\nGr".utf8)
        data.append(0xFC)
        data.append(contentsOf: Array("n\n".utf8))
        let mail = Mail.parse(data)
        #expect(mail.subject == "plain")
        #expect(mail.text == "Grün\n")
        #expect(Mail.parse(Data()).subject == "")
    }

    @Test func pullStatus() {
        let s = Server.parseStatus("""
        credits:   19
        addresses: 0 of 3 confirmed
        devices:   2 of 5
        pull:      until 2027-12-21, 3 waiting (12 KB)
                   this device holds the pull key
        """)
        #expect(s.pullUntil == "2027-12-21")
        #expect(s.pullWaiting == 3)
        #expect(s.pullKey == .thisDevice)
        #expect(Server.pullActive(s, now: ISO8601DateFormatter().date(from: "2027-12-21T23:59:00Z")!))
        #expect(!Server.pullActive(s, now: ISO8601DateFormatter().date(from: "2027-12-22T00:00:01Z")!))
        let other = Server.parseStatus("credits:   1\npull:      until 2027-12-21, 0 waiting (0 KB)")
        #expect(other.pullKey == .otherDevice)
        let none = Server.parseStatus("pull:      until 2027-12-21\n           no pull key: mail waits at the sender.")
        #expect(none.pullKey == .none)
        #expect(Server.parseStatus("credits:   1").pullUntil == nil)
    }
}
