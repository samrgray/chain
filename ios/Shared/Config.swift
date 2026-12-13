import Foundation

enum Config {
    static let relayURL = URL(string: "https://chain-relay.samrgray.workers.dev")!
    static let appGroup = "group.com.samrgray.chain"

    /// Shared by the app and the notification extension.
    static var container: URL {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)!
    }
    static var databasePath: String { container.appendingPathComponent("chain.db").path }
    static var directoryFile: URL { container.appendingPathComponent("directory.json") }
    static var pinsFile: URL { container.appendingPathComponent("pins.json") }
    static var outboxFile: URL { container.appendingPathComponent("outbox.json") }
}

func nowSeconds() -> UInt64 { UInt64(Date().timeIntervalSince1970) }

/// 16 URL-safe random characters, for device and conversation IDs.
func randomID() -> String {
    var bytes = [UInt8](repeating: 0, count: 12)
    _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    return Data(bytes).base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

func randomBytes(_ n: Int) -> Data {
    var bytes = [UInt8](repeating: 0, count: n)
    _ = SecRandomCopyBytes(kSecRandomDefault, n, &bytes)
    return Data(bytes)
}
