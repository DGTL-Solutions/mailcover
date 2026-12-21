import UserNotifications

/// Runs on the phone when the server's push arrives. The push itself says only "New mail": here the phone fetches the
/// waiting mail, decrypts it with its own key and, if the person chose so in the app, writes sender and subject into
/// the notification. Neither Apple nor the server ever sees them.
final class NotificationService: UNNotificationServiceExtension {
    private let lock = NSLock()
    private var deliver: ((UNNotificationContent) -> Void)?
    /// What is shown if time runs out: the push as it came.
    private var fallback: UNNotificationContent?
    private var task: Task<Void, Never>?

    override func didReceive(_ request: UNNotificationRequest, withContentHandler handler: @escaping (UNNotificationContent) -> Void) {
        let content = (request.content.mutableCopy() as? UNMutableNotificationContent) ?? UNMutableNotificationContent()
        content.threadIdentifier = "pull"
        lock.withLock {
            deliver = handler
            fallback = content.copy() as? UNNotificationContent
        }
        task = Task {
            // The system allows about 30 seconds; leave room to hand over the result. Only an existing key: the
            // extension never starts an account of its own.
            let fresh = (try? await Inbox.shared.sync(key: Identity.existingKey(), timeout: 18)) ?? []
            PullNotification.fill(content, with: fresh, preview: PullSettings.preview, unread: Inbox.shared.unread)
            finish(content)
        }
    }

    override func serviceExtensionTimeWillExpire() {
        task?.cancel()
        finish(nil)
    }

    /// Hands over exactly once: the finished content, or the push as it came when time ran out.
    private func finish(_ content: UNNotificationContent?) {
        let (handler, shown): (((UNNotificationContent) -> Void)?, UNNotificationContent?) = lock.withLock {
            defer { deliver = nil }
            return (deliver, content ?? fallback)
        }
        guard let handler, let shown else { return }
        handler(shown)
    }
}
