import Foundation
import Security

/// Secrets shared between the app and the notification extension through the
/// App Group’s keychain access group. Stored “after first unlock, this device
/// only”: the extension can read them while the phone is locked, and they
/// never sync to iCloud.
enum Keychain {
    enum Item: String, CaseIterable {
        case storageKey      // seals the local database
        case deviceToken     // relay bearer token
        case accountKey      // the person’s account key (32 secret bytes)
        case backupKey       // seals recovery backups
        case userID
        case deviceID
        case displayName
    }

    static func data(_ item: Item) -> Data? {
        var query = base(item)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess else { return nil }
        return out as? Data
    }

    static func string(_ item: Item) -> String? {
        data(item).flatMap { String(data: $0, encoding: .utf8) }
    }

    @discardableResult
    static func set(_ value: Data, for item: Item) -> Bool {
        SecItemDelete(base(item) as CFDictionary)
        var query = base(item)
        query[kSecValueData as String] = value
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(query as CFDictionary, nil) == errSecSuccess
    }

    @discardableResult
    static func set(_ value: String, for item: Item) -> Bool {
        set(Data(value.utf8), for: item)
    }

    static func removeAll() {
        for item in Item.allCases { SecItemDelete(base(item) as CFDictionary) }
    }

    private static func base(_ item: Item) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.samrgray.chain",
            kSecAttrAccount as String: item.rawValue,
            kSecAttrAccessGroup as String: Config.appGroup,
        ]
    }
}
