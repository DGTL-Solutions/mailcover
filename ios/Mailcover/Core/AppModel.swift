import Foundation
import Observation
import UIKit

/// The account as this phone sees it: what the server says (status) and what only the phone knows (vault).
@MainActor
@Observable
final class AppModel {
    enum Phase: Equatable {
        /// Nothing asked yet.
        case starting
        /// This key has no account: buy, redeem or link.
        case welcome
        case ready
    }

    var phase: Phase = .starting
    var status = Server.Status()
    var vault: Vault
    /// The last thing that went wrong, shown as an alert.
    var problem: String?
    var busy = false

    init(vault: Vault = .load()) {
        self.vault = vault
        phase = UserDefaults.standard.bool(forKey: "hasAccount") ? .ready : .starting
    }

    // MARK: Account

    func refresh() async {
        do {
            status = Server.parseStatus(try await Server.run("status"))
            setPhase(.ready)
        } catch let r as Server.Refusal where r.noAccount {
            setPhase(.welcome)
        } catch {
            if phase == .starting { setPhase(.welcome) }
            problem = error.localizedDescription
        }
    }

    private func setPhase(_ p: Phase) {
        phase = p
        UserDefaults.standard.set(p == .ready, forKey: "hasAccount")
    }

    /// buy 20 | buy 100. The voucher is written down here before it is shown: it exists nowhere else.
    func buy(_ package: Int) async -> Vault.Voucher? {
        await perform {
            let text = try await Server.run("buy \(package)")
            guard let q = Server.parseQuote(text) else { throw Server.Refusal(message: text) }
            let v = Vault.Voucher(code: q.voucher, package: String(package), xmr: q.xmr, moneroAddress: q.address,
                                  created: .now)
            vault.vouchers.insert(v, at: 0)
            try vault.save()
            return v
        }
    }

    /// Returns true once the credits are on the account.
    func redeem(_ code: String) async -> Bool {
        let code = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !code.isEmpty, !code.contains(" ") else { return false }
        let ok: Bool? = await perform {
            _ = try await Server.run("redeem \(code)")
            if let i = vault.vouchers.firstIndex(where: { $0.code == code }) {
                vault.vouchers[i].redeemed = true
            }
            try vault.save()
            await refresh()
            return true
        }
        return ok ?? false
    }

    func link(_ code: String) async -> Bool {
        let code = code.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !code.isEmpty, !code.contains(" ") else { return false }
        let ok: Bool? = await perform {
            _ = try await Server.run("link \(code)")
            await refresh()
            return true
        }
        return ok ?? false
    }

    func newLinkCode() async -> String? {
        await perform { Server.parseLinkCode(try await Server.run("link")) } ?? nil
    }

    func devices() async -> [Server.Device] {
        await perform { Server.parseDevices(try await Server.run("keys")) } ?? []
    }

    func revoke(_ device: Server.Device) async {
        _ = await perform { try await Server.run("revoke \(device.number)") }
        await refresh()
    }

    // MARK: Addresses

    var confirmedAddresses: [String] { vault.addresses.filter(\.confirmed).map(\.email) }

    /// Starts the confirmation of an address: the caller opens the email it returns.
    func confirm(_ email: String) async -> Server.Confirmation? {
        let email = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return await perform {
            let text = try await Server.run("verify")
            guard let c = Server.parseConfirmation(text) else { throw Server.Refusal(message: text) }
            vault.addresses.removeAll { $0.email == email }
            vault.addresses.append(.init(email: email, confirmed: false, requested: .now))
            try vault.save()
            return c
        }
    }

    /// After the confirmation email: the server counts confirmed addresses, so one more means the pending one is
    /// through. Returns true if it is.
    func checkConfirmation(_ email: String) async -> Bool {
        let before = vault.addresses.filter(\.confirmed).count
        await refresh()
        guard status.addresses > before, let i = vault.addresses.firstIndex(where: { $0.email == email }) else { return false }
        vault.addresses[i].confirmed = true
        try? vault.save()
        return true
    }

    func forget(_ address: Vault.Address) async {
        if address.confirmed {
            guard await perform({ try await Server.run("forget \(address.email)") }) != nil else { return }
        }
        vault.addresses.removeAll { $0.email == address.email }
        try? vault.save()
        await refresh()
    }

    /// For an address confirmed elsewhere (on the computer): the server can't name it, the person can.
    func addConfirmed(_ email: String) {
        let email = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard Server.looksLikeEmail(email) else { return }
        vault.addresses.removeAll { $0.email == email }
        vault.addresses.append(.init(email: email, confirmed: true, requested: .now))
        try? vault.save()
    }

    // MARK: Aliases

    /// Makes an alias, writes it down and copies it.
    func newAlias(to email: String, label: String) async -> Vault.Alias? {
        let alias: Vault.Alias? = await perform {
            let text = try await Server.run("new \(email)")
            guard let address = Server.parseAlias(text) else { throw Server.Refusal(message: text) }
            let a = Vault.Alias(address: address, label: label.trimmingCharacters(in: .whitespacesAndNewlines),
                                forwardsTo: email, created: .now)
            vault.aliases.insert(a, at: 0)
            try vault.save()
            return a
        }
        if let alias {
            UIPasteboard.general.string = alias.address
            status.credits = max(0, status.credits - 1)
        }
        return alias
    }

    func delete(_ alias: Vault.Alias) async {
        do {
            _ = try await Server.run("off \(alias.address)")
        } catch let r as Server.Refusal where r.unknownAlias {
            // Gone already: drop it here too.
        } catch {
            problem = error.localizedDescription
            return
        }
        vault.aliases.removeAll { $0.address == alias.address }
        try? vault.save()
    }

    func rename(_ alias: Vault.Alias, to label: String) {
        guard let i = vault.aliases.firstIndex(of: alias) else { return }
        vault.aliases[i].label = label
        try? vault.save()
    }

    // MARK: Helpers

    /// Runs a server call with the busy flag; failures land in `problem` and give nil.
    private func perform<T>(_ body: () async throws -> T) async -> T? {
        busy = true
        defer { busy = false }
        do {
            return try await body()
        } catch {
            problem = error.localizedDescription
            return nil
        }
    }
}
