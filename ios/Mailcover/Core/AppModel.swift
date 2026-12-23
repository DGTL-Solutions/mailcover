import DeviceCheck
import Foundation
import Observation
import UIKit
import WidgetKit

/// The account as this phone sees it: what the server says (status) and what only the phone knows (vault).
@MainActor
@Observable
final class AppModel {
    enum Phase: Equatable {
        /// Nothing asked yet.
        case starting
        /// This key has no account: try, buy or link.
        case welcome
        case ready
    }

    var phase: Phase = .starting
    var status = Server.Status()
    var vault: Vault {
        didSet {
            guard vault != oldValue else { return }
            QuickActions.update(vault)
            WidgetCenter.shared.reloadAllTimelines()
        }
    }
    /// The last thing that went wrong, shown as an alert.
    var problem: String?

    /// Shows an error. A cancelled task is no error: SwiftUI cancels a view's work when the view changes or goes away.
    func report(_ error: Error) {
        if error is CancellationError { return }
        problem = error.localizedDescription
    }
    var busy = false

    init(vault: Vault = .load()) {
        self.vault = vault
        QuickActions.update(vault)
        phase = UserDefaults.standard.bool(forKey: "hasAccount") ? .ready : .starting
        #if DEBUG
        if demo { showDemo() }
        #endif
    }

    #if DEBUG
    /// Launched with -demo (screenshots, UI checks): a made-up account, nothing goes to the server or to disk.
    let demo = AppModel.isDemo
    nonisolated static let isDemo = ProcessInfo.processInfo.arguments.contains("-demo")

    private func showDemo() {
        if ProcessInfo.processInfo.arguments.contains("-welcome") {
            phase = .welcome
            return
        }
        let day: TimeInterval = 86400
        let german = Locale.current.language.languageCode == .german
        vault = Vault(aliases: [
            .init(address: "k3p7x2qvmd4l7wjt5n2bh6rcza@mailcover.de", label: german ? "Fahrradladen" : "Bike shop", forwardsTo: "me@example.com", created: .now - 2 * day),
            .init(address: "q2m5ztd7hx4wbn3ck6vrj2pl7a@mailcover.de", label: "Newsletter", forwardsTo: "me@example.com", created: .now - 9 * day),
            .init(address: "w7ra3fkq2zmx5dpt6ch4nly2vb@mailcover.de", label: german ? "Bahntickets" : "Train tickets", forwardsTo: "me@example.com", created: .now - 30 * day),
            .init(address: "h4vq6nzk2rjx7mbt3wdl5cfp2s@mailcover.de", label: german ? "Fitnessstudio" : "Gym", forwardsTo: "me@example.com", created: .now - 41 * day),
            .init(address: "z6cw3ypd5ktg2qhn7vxs4mrb3j@mailcover.de", label: german ? "Pizzadienst" : "Pizza delivery", forwardsTo: "me@example.com", created: .now - 58 * day),
        ], addresses: [.init(email: "me@example.com", confirmed: true, requested: .now - 30 * day)])
        status = Server.Status(credits: 17, addresses: 1, devices: 2)
        if ProcessInfo.processInfo.arguments.contains("-pull") {
            status.pullUntil = "2027-12-21"
            status.pullKey = .thisDevice
            vault.aliases.insert(.init(address: "p7kq2x4mdw3lt6zn5vbh7rca2j@mailcover.de", label: "Bank", forwardsTo: Vault.pull,
                                       created: .now - 5 * day), at: 1)
        }
        phase = .ready
    }
    #else
    let demo = false
    #endif

    // MARK: Account

    func refresh() async {
        guard !demo else { return }
        do {
            status = Server.parseStatus(try await Server.run("status"))
            setPhase(.ready)
        } catch let r as Server.Refusal where r.noAccount {
            setPhase(.welcome)
        } catch {
            if phase == .starting { setPhase(.welcome) }
            report(error)
        }
    }

    private func setPhase(_ p: Phase) {
        phase = p
        UserDefaults.standard.set(p == .ready, forKey: "hasAccount")
    }

    /// The server says in its help whether it gives them.
    var freeOffered = false

    func checkFree() async {
        guard !demo, DCDevice.current.isSupported, let help = try? await Server.run("help") else { return }
        freeOffered = help.contains(" free ")
    }

    /// Three aliases once per iPhone. Apple vouches for the device without saying which one it is.
    func claimFree() async {
        _ = await perform {
            let token = try await DCDevice.current.generateToken()
            _ = try await Server.run("free \(token.base64EncodedString())")
            await refresh()
        }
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

    /// A token for a password manager, to one confirmed address. Shown once, never stored on the phone either.
    func newToken(for email: String) async -> String? {
        let token: String? = await perform {
            let text = demo ? "mct1_" + String((0..<120).map { _ in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".randomElement()! })
                : try await Server.run("token \(email)")
            guard let t = Server.parseToken(text) else { throw Server.Refusal(message: text) }
            return t
        }
        if token != nil { await refresh() }
        return token
    }

    func revoke(_ device: Server.Device) async {
        _ = await perform { try await Server.run("revoke \(device.number)") }
        await refresh()
    }

    /// Deletes everything: the aliases, which only this phone knows, then the account with its other devices, then
    /// the mail, the list and the key on this phone. What failed can be tried again: nothing is forgotten here
    /// before the server has deleted it.
    func deleteAll() async -> Bool {
        let done: Bool? = await perform {
            if !demo {
                for alias in vault.aliases {
                    try await deleteOnServer(alias)
                    vault.aliases.removeAll { $0.address == alias.address }
                    try save()
                }
                do {
                    _ = try await Server.run("delete-all yes")
                } catch let r as Server.Refusal where r.noAccount {
                    // Gone already
                }
                Inbox.shared.delete(Set(Inbox.shared.items().map(\.id)))
                Identity.delete()
            }
            vault = Vault()
            try save()
            PullSettings.notify = false
            PullModel.shared.reload()
            status = Server.Status()
            freeOffered = false
            return true
        }
        guard done == true else { return false }
        setPhase(.welcome)
        return true
    }

    /// The server takes about 20 connections a minute: with a long list, wait and go on.
    private func deleteOnServer(_ alias: Vault.Alias) async throws {
        for attempt in 1... {
            do {
                _ = try await Server.run("off \(alias.address)")
                return
            } catch let r as Server.Refusal {
                if r.unknownAlias { return }
                throw r
            } catch {
                if attempt == 5 || error is CancellationError { throw error }
                try await Task.sleep(for: .seconds(15))
            }
        }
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
            try save()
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
        try? save()
        return true
    }

    func forget(_ address: Vault.Address) async {
        if address.confirmed {
            guard await perform({ try await Server.run("forget \(address.email)") }) != nil else { return }
        }
        vault.addresses.removeAll { $0.email == address.email }
        try? save()
        await refresh()
    }

    /// For an address confirmed elsewhere (on the computer): the server can't name it, the person can.
    func addConfirmed(_ email: String) {
        let email = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard Server.looksLikeEmail(email) else { return }
        vault.addresses.removeAll { $0.email == email }
        vault.addresses.append(.init(email: email, confirmed: true, requested: .now))
        try? save()
    }

    // MARK: Aliases

    /// Pull is paid for: pull aliases can be made and mail can be fetched.
    var pullActive: Bool { Server.pullActive(status) }

    /// Makes an alias, writes it down and copies it. `Vault.pull` as the target makes a pull alias.
    func newAlias(to email: String, label: String) async -> Vault.Alias? {
        let alias: Vault.Alias? = await perform {
            let text = demo ? String((0..<26).map { _ in "abcdefghijklmnopqrstuvwxyz234567".randomElement()! }) + "@mailcover.de"
                : try await Server.run(email == Vault.pull ? "new --pull" : "new \(email)")
            guard let address = Server.parseAlias(text) else { throw Server.Refusal(message: text) }
            let a = Vault.Alias(address: address, label: label.trimmingCharacters(in: .whitespacesAndNewlines),
                                forwardsTo: email, created: .now)
            vault.aliases.insert(a, at: 0)
            try save()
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
            report(error)
            return
        }
        vault.aliases.removeAll { $0.address == alias.address }
        try? save()
    }

    func rename(_ alias: Vault.Alias, to label: String) {
        guard let i = vault.aliases.firstIndex(of: alias) else { return }
        vault.aliases[i].label = label
        try? save()
    }

    // MARK: Helpers

    /// Writes the list down; the demo account never touches the real one.
    private func save() throws {
        guard !demo else { return }
        try vault.save()
    }

    /// Runs a server call with the busy flag; failures land in `problem` and give nil.
    private func perform<T>(_ body: () async throws -> T) async -> T? {
        busy = true
        defer { busy = false }
        do {
            return try await body()
        } catch {
            report(error)
            return nil
        }
    }
}
