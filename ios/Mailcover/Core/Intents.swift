import AppIntents
import UIKit

/// "New alias" for Siri, Spotlight, the Action button, widgets and the Shortcuts app, without opening mailcover.
struct NewAliasIntent: AppIntent {
    static let title: LocalizedStringResource = "New Alias"
    static let description = IntentDescription("Makes a new mailcover alias and copies it.")

    @Parameter(title: "Label", description: "Shown only on this phone, e.g. the shop.")
    var label: String?

    static var parameterSummary: some ParameterSummary { Summary("New alias labelled \(\.$label)") }

    @MainActor
    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog {
        var vault = Vault.load()
        guard let target = vault.addresses.first(where: \.confirmed)?.email else {
            throw Server.Refusal(message: "confirm an address in the mailcover app first")
        }
        let text = try await Server.run("new \(target)")
        guard let address = Server.parseAlias(text) else { throw Server.Refusal(message: text) }
        vault.aliases.insert(.init(address: address, label: label ?? "", forwardsTo: target, created: .now), at: 0)
        try vault.save()
        UIPasteboard.general.string = address
        return .result(value: address, dialog: "Copied \(address)")
    }
}

struct MailcoverShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: NewAliasIntent(), phrases: ["New \(.applicationName) alias", "Make a \(.applicationName) alias"],
                    shortTitle: "New Alias", systemImageName: "envelope.badge.shield.half.filled")
    }
}
