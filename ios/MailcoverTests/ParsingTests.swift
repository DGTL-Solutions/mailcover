import CryptoKit
import Foundation
import Testing
@testable import Mailcover

/// The texts below are copied from the server (internal/sshd/sshd.go). If one changes there, it fails here.
struct ParsingTests {
    @Test func status() {
        let s = Server.parseStatus("credits:   19\naddresses: 1 of 3 confirmed\ndevices:   2 of 8\npull:      until 2027-12-01, 3 waiting (12 KB)")
        #expect(s == Server.Status(credits: 19, addresses: 1, maxAddresses: 3, devices: 2, maxDevices: 8, pullUntil: "2027-12-01", pullWaiting: 3, pullKey: .otherDevice))
    }

    @Test func confirmation() throws {
        let text = "Send one email from the address you want to confirm:\n\n  to:       v-k3p7x2@mailcover.de\n  subject:  mailcover 4821\n\nWithin 30 minutes, nothing else in the subject. Then check: ssh ssh.mailcover.de status"
        #expect(try #require(Server.parseConfirmation(text)) == Server.Confirmation(to: "v-k3p7x2@mailcover.de", subject: "mailcover 4821"))
    }

    @Test func devicesAndCodes() {
        let d = Server.parseDevices("1  0a1b2c3d  (this device)\n3  ffee0011\n4  4e5f6a7b  (API token)\n")
        #expect(d.map(\.number) == [1, 3, 4])
        #expect(d[0].current && !d[1].current && !d[2].current)
        #expect(!d[0].token && !d[1].token && d[2].token)
        #expect(Server.parseLinkCode("On the new device, within 10 minutes:\n  ssh ssh.mailcover.de link abcd-efgh") == "abcd-efgh")
    }

    @Test func token() {
        let t = "mct1_" + String(repeating: "aZ09-_", count: 20)
        #expect(Server.parseToken(t + "\n") == t)
        #expect(Server.parseToken("this address is not confirmed yet, run: verify") == nil)
        #expect(Server.parseToken("mct1_short") == nil)
        #expect(Server.parseToken(t + " extra") == nil)
    }

    @Test func alias() {
        #expect(Server.parseAlias("k3p7x2qvmd4l7wjt5n2bh6rcza@mailcover.de\n") == "k3p7x2qvmd4l7wjt5n2bh6rcza@mailcover.de")
        #expect(Server.parseAlias("no credits left, buy more: buy 100") == nil)
        #expect(Server.looksLikeEmail("me@example.com"))
        #expect(!Server.looksLikeEmail("me@example"))
        #expect(!Server.looksLikeEmail("me @example.com"))
    }

    @Test func refusalsNameOnlyTheFact() {
        #expect(Server.Refusal(message: "no credits left, buy more: buy 100").errorDescription == "No credits left.")
        #expect(Server.Refusal(message: "no account for this key yet. Start with: ssh ssh.mailcover.de buy 100").errorDescription == "No account for this key yet.")
        #expect(Server.Refusal(message: "unknown or expired code").errorDescription == "Unknown or expired code.")
    }

    @Test func finalPurchaseAnswers() {
        #expect(Store.final("this purchase was already redeemed"))
        #expect(Store.final("not a valid App Store purchase"))
        #expect(!Store.final("unknown product"))
        #expect(!Store.final("sold out for now, please try again later"))
        #expect(!Store.final("App Store purchases are not accepted here"))
        #expect(!Store.final("too many attempts, try again in an hour"))
    }

    @Test func vaultRoundTrip() throws {
        let url = URL.temporaryDirectory.appending(path: UUID().uuidString)
        var v = Vault()
        v.aliases.append(.init(address: "a@mailcover.de", label: "Shop", forwardsTo: "me@example.com", created: .now))
        try v.save(to: url)
        #expect(Vault.load(from: url).aliases.first?.label == "Shop")
        #expect(v.export.contains("a@mailcover.de"))
    }
}

struct WireTests {
    @Test func mpint() {
        var w = WireWriter()
        w.mpint(Data([0x00, 0x00, 0x80, 0x01]))
        #expect(w.data == Data([0, 0, 0, 3, 0x00, 0x80, 0x01]))
        var z = WireWriter()
        z.mpint(Data([0, 0]))
        #expect(z.data == Data([0, 0, 0, 0]))
    }

    @Test func roundTrip() throws {
        var w = WireWriter()
        w.byte(7)
        w.uint32(0xDEADBEEF)
        w.string("a,b")
        w.bool(true)
        var r = WireReader(w.data)
        #expect(try r.byte() == 7)
        #expect(try r.uint32() == 0xDEADBEEF)
        #expect(try r.nameList() == ["a", "b"])
        #expect(try r.bool())
        #expect(throws: WireError.self) { try r.byte() }
    }

    @Test func fingerprint() throws {
        // ssh-keygen -lf of this key: SHA256 over the public key blob
        let key = try Curve25519.Signing.PublicKey(rawRepresentation: Data(repeating: 7, count: 32))
        #expect(SSHClient.authorizedKey(key).hasPrefix("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"))
        #expect(SSHClient.fingerprint(key).hasPrefix("SHA256:"))
    }
}
