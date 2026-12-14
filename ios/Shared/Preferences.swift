import Foundation

/// What a notification shows. Stored in the App Group so the notification
/// extension can read it. The extension decrypts either way (so the app stays
/// current); this only changes what appears on screen.
enum NotificationPreview: String, CaseIterable, Identifiable {
    case full       // sender and message
    case nameOnly   // sender, “New message”
    case none       // “Chain”, “New message”

    var id: String { rawValue }

    var label: String {
        switch self {
        case .full: return "Name and message"
        case .nameOnly: return "Name only"
        case .none: return "No details"
        }
    }

    static let key = "notificationPreview"
    static var defaults: UserDefaults { UserDefaults(suiteName: Config.appGroup)! }
    static var current: NotificationPreview {
        defaults.string(forKey: key).flatMap(NotificationPreview.init(rawValue:)) ?? .full
    }
}

/// Read receipts and typing indicators, both on unless turned off.
enum ChatPrefs {
    static let readReceiptsKey = "sendReadReceipts"
    static let typingKey = "sendTypingIndicators"
    static var sendReadReceipts: Bool { UserDefaults.standard.object(forKey: readReceiptsKey) as? Bool ?? true }
    static var sendTyping: Bool { UserDefaults.standard.object(forKey: typingKey) as? Bool ?? true }
}

/// The last message we sent a read receipt for, per conversation.
enum ReadMarks {
    private static let key = "readMarks"
    static func last(_ conversationID: String) -> String? {
        (UserDefaults.standard.dictionary(forKey: key) as? [String: String])?[conversationID]
    }
    static func set(_ localID: String, for conversationID: String) {
        var map = UserDefaults.standard.dictionary(forKey: key) as? [String: String] ?? [:]
        map[conversationID] = localID
        UserDefaults.standard.set(map, forKey: key)
    }
}
