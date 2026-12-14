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
