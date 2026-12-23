import Foundation
import Observation
import UIKit
import UserNotifications

/// Pull mail as the app shows it: the inbox on this phone, fetching, and the notifications.
@MainActor
@Observable
final class PullModel {
    static let shared = PullModel()

    private(set) var items: [Inbox.Item] = []
    private(set) var fetching = false
    /// Notifications as the person set them; mirrors PullSettings, which the extension reads.
    var notify = PullSettings.notify
    var preview = PullSettings.preview {
        didSet { PullSettings.preview = preview }
    }

    private init() {}

    var unread: Int { items.filter { !$0.read }.count }

    func reload(_ model: AppModel? = nil) {
        #if DEBUG
        if AppModel.isDemo {
            items = ProcessInfo.processInfo.arguments.contains("-pull") ? Self.demoItems : []
            return
        }
        #endif
        items = Inbox.shared.items()
        UNUserNotificationCenter.current().setBadgeCount(unread)
    }

    /// Fetches what waits on the server. Only the device that holds the pull key can read it, so only it fetches:
    /// another device would take mail off the server that it cannot open.
    func fetch(_ model: AppModel) async {
        guard !model.demo, model.pullActive, model.status.pullKey == .thisDevice, !fetching else { return }
        fetching = true
        defer { fetching = false }
        // iOS ends an app that sits in the background holding a lock in the shared folder: ask for time, and stop the
        // fetch cleanly (saved mail stays, the rest comes next time) when it runs out.
        let work = Task { try await Inbox.shared.sync(key: Identity.existingKey(), timeout: 600) }
        let background = UIApplication.shared.beginBackgroundTask(withName: "pull") { work.cancel() }
        defer { UIApplication.shared.endBackgroundTask(background) }
        do {
            _ = try await work.value
        } catch is CancellationError {
        } catch Inbox.SyncError.busy {
            // The notification extension is at it: its result shows up with the reload
        } catch {
            model.report(error)
        }
        reload(model)
        await model.refresh()
    }

    func open(_ item: Inbox.Item) -> Mail? {
        #if DEBUG
        if AppModel.isDemo { return Mail.parse(Data(Self.demoMail(item).utf8)) }
        #endif
        guard let data = try? Data(contentsOf: Inbox.shared.file(item.id)) else { return nil }
        Inbox.shared.markRead(item.id)
        if let i = items.firstIndex(where: { $0.id == item.id }) { items[i].read = true }
        UNUserNotificationCenter.current().setBadgeCount(unread)
        return Mail.parse(data)
    }

    func delete(_ ids: Set<String>) {
        Inbox.shared.delete(ids)
        items.removeAll { ids.contains($0.id) }
        UNUserNotificationCenter.current().setBadgeCount(unread)
        UNUserNotificationCenter.current().removeAllDeliveredNotifications()
    }

    /// Makes this phone the one new pull mail is encrypted to.
    func takeKey(_ model: AppModel) async {
        do {
            _ = try await Server.run("pullkey")
        } catch {
            model.report(error)
            return
        }
        await model.refresh()
        sent = nil
        if notify { register() }
        await fetch(model)
    }

    // MARK: Notifications

    /// Turns notifications on: asks iOS, then registers with Apple; the token goes to the server in `registered`.
    func setNotify(_ on: Bool, _ model: AppModel) async {
        if on {
            let granted = (try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])) ?? false
            guard granted else {
                notify = false
                model.problem = String(localized: "Notifications are off for mailcover. Turn them on in Settings › Apps › mailcover › Notifications.")
                return
            }
            notify = true
            PullSettings.notify = true
            register()
        } else {
            notify = false
            PullSettings.notify = false
            sent = nil
            guard !model.demo else { return }
            do { _ = try await Server.run("push off") } catch { model.report(error) }
        }
    }

    /// At launch and after a key change: Apple may hand out a new token at any time.
    func register() {
        guard PullSettings.notify else { return }
        UIApplication.shared.registerForRemoteNotifications()
    }

    /// The command last sent in this run of the app. Sent again at every launch: the server drops the token when the
    /// pull key moves, and only a fresh registration finds out.
    private var sent: String?

    /// The device token from Apple, for the server.
    func registered(_ token: Data, _ model: AppModel) async {
        guard PullSettings.notify, !model.demo else { return }
        if model.phase != .ready || model.status.pullUntil == nil { await model.refresh() }
        guard model.pullActive, model.status.pullKey == .thisDevice else { return }
        let hex = token.map { String(format: "%02x", $0) }.joined()
        #if DEBUG
        let command = "push \(hex) sandbox" // builds from Xcode get their pushes from Apple's sandbox
        #else
        let command = "push \(hex)"
        #endif
        guard sent != command else { return }
        do {
            _ = try await Server.run(command)
            sent = command
        } catch {
            model.report(error)
        }
    }


    #if DEBUG
    private static let german = Locale.current.language.languageCode == .german
    static let demoItems: [Inbox.Item] = [
        .init(id: String(repeating: "a", count: 32), received: .now - 600, from: german ? "Musterbank <service@bank.example>" : "Example Bank <service@bank.example>",
              subject: german ? "Ihr Kontoauszug für November ist da" : "Your statement for November is ready", alias: "p7kq2x4mdw3lt6zn5vbh7rca2j@mailcover.de", size: 18000),
        .init(id: String(repeating: "b", count: 32), received: .now - 86400, from: "\"Dr. Weber\" <praxis@weber.example>",
              subject: german ? "Termin bestätigt: Dienstag, 9:30 Uhr" : "Appointment confirmed: Tuesday, 9:30", alias: "p7kq2x4mdw3lt6zn5vbh7rca2j@mailcover.de", size: 9000, read: true),
        .init(id: String(repeating: "c", count: 32), received: .now - 2 * 86400, from: german ? "Finanzamt <noreply@elster.example>" : "Tax office <noreply@tax.example>",
              subject: german ? "Neue Nachricht in Ihrem Postfach" : "New message in your mailbox", alias: "p7kq2x4mdw3lt6zn5vbh7rca2j@mailcover.de", size: 7000, read: true),
    ]

    static func demoMail(_ item: Inbox.Item) -> String {
        """
        From: \(item.from)\r
        To: \(item.alias)\r
        Subject: \(item.subject)\r
        Date: Mon, 21 Dec 2026 09:12:00 +0100\r
        Content-Type: text/plain; charset=utf-8\r
        \r
        Hello,\r
        \r
        your document is ready. This mail was encrypted to your phone the moment it arrived and decrypted only here.\r
        \r
        Kind regards\r
        """
    }
    #endif
}
