import Foundation
import UserNotifications

/// The text of a pull notification, made on the phone from mail it decrypted itself.
enum PullNotification {
    static func fill(_ content: UNMutableNotificationContent, with fresh: [Inbox.Item], preview: PullSettings.Preview, unread: Int) {
        content.badge = NSNumber(value: unread)
        guard let newest = fresh.first else { return } // fetched already, or not readable here: keep "New mail"
        content.userInfo["mail"] = newest.id
        guard preview == .full else {
            content.title = "mailcover"
            content.body = fresh.count == 1 ? String(localized: "New mail") : String(localized: "\(fresh.count) new mails")
            return
        }
        content.title = Mail.displayName(newest.from).isEmpty ? "mailcover" : Mail.displayName(newest.from)
        content.subtitle = label(for: newest.alias)
        let subject = newest.subject.isEmpty ? String(localized: "(no subject)") : newest.subject
        content.body = fresh.count == 1 ? subject : String(localized: "\(subject)\nand \(fresh.count - 1) more")
    }

    /// The name the person gave the alias in the app, if the list can be read right now.
    private static func label(for alias: String) -> String {
        guard !alias.isEmpty else { return "" }
        let entry = Vault.load().aliases.first { $0.address.caseInsensitiveCompare(alias) == .orderedSame }
        if let label = entry?.label, !label.isEmpty { return label }
        return alias
    }
}
