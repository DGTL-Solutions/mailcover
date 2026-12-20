import SwiftUI
import UIKit

/// Ways into the app from outside it: the Control Center button, the widgets, the icon's quick actions and links.
@MainActor
@Observable
final class Router {
    static let shared = Router()

    /// Show "New alias" and make one at once.
    var quickNewAlias = false
    /// A short note at the bottom, e.g. after copying from a quick action.
    var toast: String?

    func quickAlias() { quickNewAlias = true }

    func open(_ url: URL) {
        guard url.scheme == "mailcover" else { return }
        if url.host() == "new" { quickAlias() }
    }

    func handle(_ item: UIApplicationShortcutItem) {
        switch item.type {
        case QuickActions.new:
            quickAlias()
        case QuickActions.copy:
            guard let alias = item.userInfo?["alias"] as? String else { return }
            UIPasteboard.general.string = alias
            show("Copied \(item.localizedTitle)")
        default:
            break
        }
    }

    func show(_ text: String) {
        toast = text
        Task {
            try? await Task.sleep(for: .seconds(2))
            if toast == text { toast = nil }
        }
    }
}

/// The menu on the app icon: "New Alias", then the three newest aliases to copy.
enum QuickActions {
    static let new = "de.mailcover.new"
    static let copy = "de.mailcover.copy"

    static func update(_ vault: Vault) {
        var items = [UIApplicationShortcutItem(type: new, localizedTitle: "New Alias", localizedSubtitle: "Made and copied",
                                               icon: UIApplicationShortcutIcon(systemImageName: "plus"))]
        for alias in vault.aliases.prefix(3) {
            items.append(UIApplicationShortcutItem(type: copy, localizedTitle: alias.label.isEmpty ? "Alias" : alias.label,
                                                   localizedSubtitle: alias.address,
                                                   icon: UIApplicationShortcutIcon(systemImageName: "doc.on.doc"),
                                                   userInfo: ["alias": alias.address as NSString]))
        }
        UIApplication.shared.shortcutItems = items
    }
}

/// Quick actions reach the app through these two: at launch, and while it runs.
final class AppDelegate: NSObject, UIApplicationDelegate {
    func application(_ application: UIApplication, configurationForConnecting session: UISceneSession,
                     options: UIScene.ConnectionOptions) -> UISceneConfiguration {
        if let item = options.shortcutItem { Task { @MainActor in Router.shared.handle(item) } }
        let config = UISceneConfiguration(name: nil, sessionRole: session.role)
        config.delegateClass = SceneDelegate.self
        return config
    }
}

final class SceneDelegate: NSObject, UIWindowSceneDelegate {
    func windowScene(_ windowScene: UIWindowScene, performActionFor item: UIApplicationShortcutItem) async -> Bool {
        await MainActor.run { Router.shared.handle(item) }
        return true
    }
}
