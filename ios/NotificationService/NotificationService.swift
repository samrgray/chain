import UserNotifications

/// Pushes arrive as “Chain: New message” with only ciphertext inside. This
/// extension catches up on the conversation (decrypting in order, into the
/// shared store) and rewrites the notification with the sender and text.
final class NotificationService: UNNotificationServiceExtension {
    private var contentHandler: ((UNNotificationContent) -> Void)?
    private var content: UNMutableNotificationContent?
    private var task: Task<Void, Never>?

    override func didReceive(_ request: UNNotificationRequest, withContentHandler handler: @escaping (UNNotificationContent) -> Void) {
        contentHandler = handler
        let content = (request.content.mutableCopy() as? UNMutableNotificationContent) ?? UNMutableNotificationContent()
        self.content = content

        let info = request.content.userInfo
        guard let conversationID = info["c"] as? String,
              let seq = (info["s"] as? NSNumber)?.uint64Value,
              let engine = Engine.load()
        else { return deliver() }
        content.threadIdentifier = conversationID

        task = Task {
            var message: StoredMessage?
            do {
                let outcomes = try await engine.syncConversation(conversationID)
                message = Self.find(seq, in: outcomes)
            } catch {
                // Offline: if this is the very next message and the push carried
                // it, decrypt it directly.
                if let b64 = info["d"] as? String, let data = Data(base64Encoded: b64),
                   let outcome = await engine.ingestIfNext(conversationID, seq: seq, data: data) {
                    message = Self.find(seq, in: [outcome])
                }
            }
            if message == nil {
                // The app may have decrypted it first.
                message = await engine.messages(conversationID, limit: 50).first { $0.seq == seq }
            }
            let preview = NotificationPreview.current
            if preview == .none {
                content.title = "Chain"
                content.subtitle = ""
                content.body = "New message"
            } else if let message, let text = message.decodedBody?.summary {
                let directory = Cache.directory()
                let sender = directory.name(message.senderUserId)
                let conv = Cache.conversations().first { $0.id == conversationID }
                if let conv, conv.memberUserIds.count > 2 {
                    content.title = Cache.title(for: conversationID, me: engine.userID)
                    content.subtitle = sender
                } else {
                    content.title = sender
                }
                content.body = preview == .full ? text : "New message"
                // Show the photo itself in the notification when it downloads in time.
                if preview == .full, let ref = message.decodedBody?.image,
                   let data = try? await engine.imageData(ref) {
                    let file = FileManager.default.temporaryDirectory.appendingPathComponent("\(ref.blob).jpg")
                    if (try? data.write(to: file)) != nil,
                       let attachment = try? UNNotificationAttachment(identifier: ref.blob, url: file) {
                        content.attachments = [attachment]
                    }
                }
            }
            self.deliver()
        }
    }

    override func serviceExtensionTimeWillExpire() {
        task?.cancel()
        deliver()
    }

    private func deliver() {
        guard let handler = contentHandler, let content else { return }
        contentHandler = nil
        handler(content)
    }

    private static func find(_ seq: UInt64, in outcomes: [IngestOutcome]) -> StoredMessage? {
        for o in outcomes {
            if case let .stored(message) = o, message.seq == seq { return message }
        }
        return nil
    }
}
