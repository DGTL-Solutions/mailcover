import SwiftUI
import UIKit
import UserNotifications

/// Ways into the app from outside it: the Control Center button, the widgets, the icon's quick actions and links.
@MainActor
@Observable
final class Router {
    static let shared = Router()

    enum Tab: Hashable {
        case aliases, pull, account
    }

    #if DEBUG
    /// Screenshots: -tab pull or -tab account opens that tab.
    var tab: Tab = ProcessInfo.processInfo.arguments.contains("pull") ? .pull
        : ProcessInfo.processInfo.arguments.contains("account") ? .account : .aliases
    #else
    var tab: Tab = .aliases
    #endif
    /// A pull mail to open, from a tapped notification.
    var mail: String?
    /// Show "New alias" and make one at once.
    #if DEBUG
    var quickNewAlias = ProcessInfo.processInfo.arguments.contains("-new")
    #else
    var quickNewAlias = false
    #endif
    /// A short note at the bottom, e.g. after copying from a quick action.
    var toast: String?

    func quickAlias() { quickNewAlias = true }

    func open(_ url: URL) {
        guard url.scheme == "mailcover" else { return }
        if url.host() == "new" { quickAlias() }
        if url.host() == "pull" { tab = .pull }
    }

    func openMail(_ id: String?) {
        tab = .pull
        mail = id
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

/// Quick actions reach the app through these two: at launch, and while it runs. Push tokens and tapped notifications
/// come here too.
final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    /// Set by the app once its model exists.
    @MainActor static var model: AppModel?

    func application(_ application: UIApplication, didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken token: Data) {
        Task { @MainActor in
            guard let model = Self.model else { return }
            await PullModel.shared.registered(token, model)
        }
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        Task { @MainActor in Self.model?.report(error) }
    }

    /// In the app: show it, and the inbox already has the mail (the extension fetched it).
    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async
        -> UNNotificationPresentationOptions {
        await MainActor.run { PullModel.shared.reload(Self.model) }
        return [.banner, .list, .sound, .badge]
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        let id = response.notification.request.content.userInfo["mail"] as? String
        await MainActor.run {
            PullModel.shared.reload(Self.model)
            Router.shared.openMail(id)
        }
    }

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
