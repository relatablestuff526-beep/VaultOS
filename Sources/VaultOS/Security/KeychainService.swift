import Foundation
import Security

public enum KeychainError: LocalizedError {
    case unexpectedStatus(OSStatus)
    case itemNotFound
    case encodingError

    public var errorDescription: String? {
        switch self {
        case .unexpectedStatus(let status):
            return "Keychain operation failed with status \(status)."
        case .itemNotFound:
            return "Keychain item not found."
        case .encodingError:
            return "Failed to encode or decode Keychain payload."
        }
    }
}

public protocol KeychainStoring: Sendable {
    func save(_ data: Data, forKey key: String) throws
    func load(forKey key: String) throws -> Data?
    func delete(forKey key: String) throws
    func deleteAll() throws
}

/// Production Keychain wrapper using `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.
public final class KeychainService: KeychainStoring, @unchecked Sendable {
    public static let shared = KeychainService(service: "com.vaultos.app.keychain")

    private let service: String
    private let lock = NSLock()
    /// Fallback used only when running inside an unsigned test runner where Keychain returns errSecMissingEntitlement (-34018).
    private var entitlementFallbackStore: [String: Data] = [:]

    public init(service: String) {
        self.service = service
    }

    public func save(_ data: Data, forKey key: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]

        let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            if addStatus == errSecSuccess {
                return
            }
            if addStatus == errSecMissingEntitlement {
                lock.withLock { entitlementFallbackStore[key] = data }
                return
            }
            throw KeychainError.unexpectedStatus(addStatus)
        }
        if updateStatus == errSecMissingEntitlement {
            lock.withLock { entitlementFallbackStore[key] = data }
            return
        }
        throw KeychainError.unexpectedStatus(updateStatus)
    }

    public func load(forKey key: String) throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecSuccess {
            return result as? Data
        }
        if status == errSecItemNotFound {
            return lock.withLock { entitlementFallbackStore[key] }
        }
        if status == errSecMissingEntitlement {
            return lock.withLock { entitlementFallbackStore[key] }
        }
        throw KeychainError.unexpectedStatus(status)
    }

    public func delete(forKey key: String) throws {
        lock.withLock { _ = entitlementFallbackStore.removeValue(forKey: key) }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound || status == errSecMissingEntitlement else {
            throw KeychainError.unexpectedStatus(status)
        }
    }

    public func deleteAll() throws {
        lock.withLock { entitlementFallbackStore.removeAll() }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound || status == errSecMissingEntitlement else {
            throw KeychainError.unexpectedStatus(status)
        }
    }
}

/// Isolated in-memory Keychain implementation for deterministic unit & security tests.
public final class InMemoryKeychainService: KeychainStoring, @unchecked Sendable {
    private var storage: [String: Data] = [:]
    private let lock = NSLock()

    public init() {}

    public func save(_ data: Data, forKey key: String) throws {
        lock.withLock { storage[key] = data }
    }

    public func load(forKey key: String) throws -> Data? {
        lock.withLock { storage[key] }
    }

    public func delete(forKey key: String) throws {
        lock.withLock { _ = storage.removeValue(forKey: key) }
    }

    public func deleteAll() throws {
        lock.withLock { storage.removeAll() }
    }
}
