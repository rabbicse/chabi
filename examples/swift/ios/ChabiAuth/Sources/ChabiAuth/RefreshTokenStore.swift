import Foundation
import Security

public protocol RefreshTokenStore: Sendable {
    func load() throws -> String?
    func save(_ token: String) throws
    func clear() throws
}

/// Keeps the refresh token in the Keychain: readable only while the device is
/// unlocked, never synced to iCloud and never restored to another device.
/// Access tokens are short-lived and stay in memory.
public struct KeychainStore: RefreshTokenStore {
    private let service: String

    public init(service: String) { self.service = service }

    private var item: [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: "refresh-token",
         kSecUseDataProtectionKeychain: true]
    }

    public func load() throws -> String? {
        var query = item
        query[kSecReturnData] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else { throw AuthError.keychain(status) }
        return String(data: data, encoding: .utf8)
    }

    public func save(_ token: String) throws {
        let value: [CFString: Any] = [kSecValueData: Data(token.utf8),
                                      kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
        var status = SecItemUpdate(item as CFDictionary, value as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(item.merging(value) { _, new in new } as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw AuthError.keychain(status) }
    }

    public func clear() throws {
        let status = SecItemDelete(item as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw AuthError.keychain(status) }
    }
}
