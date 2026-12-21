import UserNotifications

/// Runs on the phone when the server's push arrives. The push itself says only "New mail": here the phone fetches the
/// waiting mail, decrypts it with its own key and, if the person chose so in the app, writes sender and subject into
/// the notification. Neither Apple nor the server ever sees them.
final class NotificationService: UNNotificationServiceExtension {
    private var deliver: ((UNNotificationContent) -> Void)?
    private var content: UNMutableNotificationContent?
    private var task: Task<Void, Never>?

    override func didReceive(_ request: UNNotificationRequest, withContentHandler handler: @escaping (UNNotificationContent) -> Void) {
        deliver = handler
        let content = (request.content.mutableCopy() as? UNMutableNotificationContent) ?? UNMutableNotificationContent()
        content.threadIdentifier = "pull"
        self.content = content
        task = Task {
            // The system allows about 30 seconds; leave room to hand over the result
            let fresh = (try? await Inbox.shared.sync(key: Identity.key(), timeout: 22)) ?? []
            PullNotification.fill(content, with: fresh, preview: PullSettings.preview, unread: Inbox.shared.unread)
            finish()
        }
    }

    override func serviceExtensionTimeWillExpire() {
        task?.cancel()
        finish()
    }

    private func finish() {
        guard let deliver, let content else { return }
        self.deliver = nil
        deliver(content)
    }
}
