import AppIntents
import Foundation
#if MAILCOVER_APP
import UIKit
import WidgetKit
#endif

/// "New alias" without opening mailcover: for Siri, Spotlight, the Action button and the Shortcuts app. Returns the
/// alias, so a shortcut can paste it somewhere.
struct NewAliasIntent: AppIntent {
    static let title: LocalizedStringResource = "New Alias"
    static let description = IntentDescription("Makes a new mailcover alias, copies it and returns it.")
    static let supportedModes: IntentModes = .background

    @Parameter(title: "Label", description: "Shown only on this phone, e.g. the shop.")
    var label: String?

    static var parameterSummary: some ParameterSummary { Summary("New alias labelled \(\.$label)") }

    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog {
        var vault = Vault.load()
        guard let target = vault.addresses.first(where: \.confirmed)?.email else {
            throw Server.Refusal(message: "confirm an address in the mailcover app first")
        }
        let text = try await Server.run("new \(target)")
        guard let address = Server.parseAlias(text) else { throw Server.Refusal(message: text) }
        vault.aliases.insert(.init(address: address, label: label ?? "", forwardsTo: target, created: .now), at: 0)
        try vault.save()
        #if MAILCOVER_APP
        await MainActor.run { UIPasteboard.general.string = address }
        WidgetCenter.shared.reloadAllTimelines()
        #endif
        return .result(value: address, dialog: "Copied \(address)")
    }
}

/// Opens mailcover and makes a new alias at once: for the Control Center button, the widgets and the quick action.
/// It sits in the app and in the widget extension; the system runs it in the app.
struct QuickAliasIntent: AppIntent {
    static let title: LocalizedStringResource = "New Alias in mailcover"
    static let description = IntentDescription("Opens mailcover with a new alias, already copied.")
    static let supportedModes: IntentModes = .foreground(.immediate)

    func perform() async throws -> some IntentResult {
        #if MAILCOVER_APP
        await MainActor.run { Router.shared.quickAlias() }
        #endif
        return .result()
    }
}

#if MAILCOVER_APP
struct MailcoverShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: NewAliasIntent(), phrases: ["New \(.applicationName) alias", "Make a \(.applicationName) alias"],
                    shortTitle: "New Alias", systemImageName: "plus.circle")
    }
}
#endif
