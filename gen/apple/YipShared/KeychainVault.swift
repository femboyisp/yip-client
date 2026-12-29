import Foundation
#if canImport(Security)
import Security
#endif

#if !canImport(Security)
public typealias OSStatus = Int32
public let errSecSuccess: OSStatus = 0
public let errSecItemNotFound: OSStatus = -25300
#endif

/// Errors encountered during Keychain vault operations.
public enum KeychainError: Error, LocalizedError {
    case unhandledStatus(OSStatus)
    case invalidData
    case itemNotFound

    public var errorDescription: String? {
        switch self {
        case .unhandledStatus(let status):
#if canImport(Security)
            if #available(iOS 11.3, macOS 10.13.4, tvOS 11.3, watchOS 4.3, *) {
                let message = SecCopyErrorMessageString(status, nil) as String? ?? "Unknown error"
                return "Keychain error (status \(status)): \(message)"
            } else {
                return "Keychain error (status \(status))"
            }
#else
            return "Keychain error (status \(status))"
#endif
        case .invalidData:
            return "Invalid data encountered in Keychain item"
        case .itemNotFound:
            return "Item not found in Keychain"
        }
    }
}

/// Hardware-backed credential and identity secret storage in the Apple Keychain.
/// Provides shared App Group access between the main iOS application and
/// the YIP NetworkExtension packet tunnel provider.
public final class KeychainVault {

    /// Default application access group shared across YIP application and extensions.
    public static var defaultAccessGroup: String {
        #if os(iOS) || os(macOS)
        let candidates = ["group.XTL-FXANBGJ5G4.com.femboyisp.yip", "group.com.femboyisp.yip"]
        for group in candidates {
            if FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) != nil {
                return group
            }
        }
        #endif
        return "group.XTL-FXANBGJ5G4.com.femboyisp.yip"
    }

    /// Standard keys used for cryptographic identity storage in YIP mesh.
    public enum KnownKey {
        public static let nodeIdentitySeed = "node_identity_seed"
        public static let mlkem768PrivateKey = "mlkem768_private_key"
        public static let mlkem512PrivateKey = "mlkem512_private_key"
        public static let deviceAuthToken = "device_auth_token"
    }

    /// The App Group entitlement identifier used for sharing items.
    public let accessGroup: String

    /// Optional explicit flag to force in-memory storage (e.g. in test suites or unentitled environments).
    public var useInMemoryStore: Bool = false

    /// errSecMissingEntitlement: an unsigned build or test runner, for which
    /// the Keychain can never hold anything. Only then is memory used. Any
    /// other failure (a locked device, say) is thrown: the stored items are
    /// still there.
    private static let missingEntitlement: OSStatus = -34018

    private static let lock = NSLock()
    private static var inMemoryStore: [String: [String: Data]] = [:]

    /// Initializes a new KeychainVault.
    ///
    /// - Parameters:
    ///   - accessGroup: Security application group identifier.
    ///     Defaults to "group.com.femboyisp.yip".
    ///   - useInMemoryStore: Whether to back storage with an in-memory dictionary.
    public init(accessGroup: String = KeychainVault.defaultAccessGroup, useInMemoryStore: Bool = false) {
        self.accessGroup = accessGroup
        self.useInMemoryStore = useInMemoryStore
    }

    // MARK: - Query Builder

#if canImport(Security)
    private func baseQuery(for key: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: key,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any
        ]
        if !accessGroup.isEmpty {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }
#endif

    private func saveToInMemoryStore(key: String, data: Data) {
        Self.lock.lock()
        defer { Self.lock.unlock() }
        var groupStore = Self.inMemoryStore[accessGroup] ?? [:]
        groupStore[key] = data
        Self.inMemoryStore[accessGroup] = groupStore
    }

    private func loadFromInMemoryStore(key: String) -> Data? {
        Self.lock.lock()
        defer { Self.lock.unlock() }
        return Self.inMemoryStore[accessGroup]?[key]
    }

    private func deleteFromInMemoryStore(key: String) throws {
        Self.lock.lock()
        defer { Self.lock.unlock() }
        guard var groupStore = Self.inMemoryStore[accessGroup], groupStore.removeValue(forKey: key) != nil else {
            throw KeychainError.itemNotFound
        }
        Self.inMemoryStore[accessGroup] = groupStore
    }

    private func hasInInMemoryStore(key: String) -> Bool {
        Self.lock.lock()
        defer { Self.lock.unlock() }
        return Self.inMemoryStore[accessGroup]?[key] != nil
    }

    // MARK: - Public Secret Operations

    /// Saves a secret to the Keychain.
    /// An existing item is updated in place, so a failure leaves it as it was.
    ///
    /// - Parameters:
    ///   - key: Identifier / account key for the secret.
    ///   - secretData: Binary data to store securely.
    /// - Throws: `KeychainError.unhandledStatus` if the operation fails.
    public func saveSecret(key: String, secretData: Data) throws {
        if useInMemoryStore {
            saveToInMemoryStore(key: key, data: secretData)
            return
        }

#if canImport(Security)
        let attributes: [String: Any] = [
            kSecValueData as String: secretData,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        var status = SecItemUpdate(baseQuery(for: key) as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            let query = baseQuery(for: key).merging(attributes) { _, new in new }
            status = SecItemAdd(query as CFDictionary, nil)
        }
        if status == Self.missingEntitlement {
            useInMemoryStore = true
            saveToInMemoryStore(key: key, data: secretData)
            return
        }
        guard status == errSecSuccess else {
            throw KeychainError.unhandledStatus(status)
        }
#else
        saveToInMemoryStore(key: key, data: secretData)
#endif
    }

    /// Loads a secret from the Keychain.
    ///
    /// - Parameter key: Identifier / account key for the secret.
    /// - Returns: The decrypted secret data, or nil if the item does not exist.
    /// - Throws: `KeychainError.invalidData` or `KeychainError.unhandledStatus`.
    public func loadSecret(key: String) throws -> Data? {
        if useInMemoryStore {
            return loadFromInMemoryStore(key: key)
        }

#if canImport(Security)
        var query = baseQuery(for: key)
        query[kSecReturnData as String] = kCFBooleanTrue as Any
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        if status == Self.missingEntitlement {
            useInMemoryStore = true
            return loadFromInMemoryStore(key: key)
        }

        switch status {
        case errSecSuccess:
            guard let data = result as? Data else {
                throw KeychainError.invalidData
            }
            return data
        case errSecItemNotFound:
            return nil
        default:
            throw KeychainError.unhandledStatus(status)
        }
#else
        return loadFromInMemoryStore(key: key)
#endif
    }

    /// Deletes a secret from the Keychain.
    ///
    /// - Parameter key: Identifier / account key for the secret to delete.
    /// - Throws: `KeychainError.itemNotFound` if the item does not exist,
    ///   or `KeychainError.unhandledStatus` for other Keychain failures.
    public func deleteSecret(key: String) throws {
        if useInMemoryStore {
            try deleteFromInMemoryStore(key: key)
            return
        }

#if canImport(Security)
        let query = baseQuery(for: key)
        let status = SecItemDelete(query as CFDictionary)

        if status == Self.missingEntitlement {
            useInMemoryStore = true
            try deleteFromInMemoryStore(key: key)
            return
        }

        switch status {
        case errSecSuccess:
            return
        case errSecItemNotFound:
            throw KeychainError.itemNotFound
        default:
            throw KeychainError.unhandledStatus(status)
        }
#else
        try deleteFromInMemoryStore(key: key)
#endif
    }

    /// Checks whether a secret exists in the Keychain without loading its payload.
    ///
    /// - Parameter key: Identifier / account key to check.
    /// - Returns: True if the secret exists, false otherwise.
    public func hasSecret(key: String) -> Bool {
        if useInMemoryStore {
            return hasInInMemoryStore(key: key)
        }

#if canImport(Security)
        var query = baseQuery(for: key)
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        let status = SecItemCopyMatching(query as CFDictionary, nil)
        if status == Self.missingEntitlement {
            useInMemoryStore = true
            return hasInInMemoryStore(key: key)
        }
        return status == errSecSuccess
#else
        return hasInInMemoryStore(key: key)
#endif
    }

    /// Removes the plaintext copies older versions kept in `stores` (#80).
    /// Call it after the values were read from or saved to this vault. A
    /// vault in memory keeps them: they are the only lasting copy then.
    public func removePlaintextCopies(of keys: [String], from stores: [UserDefaults]) {
        guard !useInMemoryStore else { return }
        for store in stores {
            for key in keys { store.removeObject(forKey: key) }
        }
    }

    /// Deletes a secret if present, ignoring item not found.
    ///
    /// - Parameter key: Identifier / account key for the secret to delete.
    /// - Throws: `KeychainError.unhandledStatus` if a non-notFound failure occurs.
    public func deleteSecretIfExists(key: String) throws {
        do {
            try deleteSecret(key: key)
        } catch KeychainError.itemNotFound {
            // Ignored
        }
    }

    /// Saves a UTF-8 string secret to the Keychain.
    ///
    /// - Parameters:
    ///   - key: Identifier / account key for the secret.
    ///   - secretString: String content to store.
    public func saveSecretString(key: String, secretString: String) throws {
        guard let data = secretString.data(using: .utf8) else {
            throw KeychainError.invalidData
        }
        try saveSecret(key: key, secretData: data)
    }

    /// Loads a UTF-8 string secret from the Keychain.
    ///
    /// - Parameter key: Identifier / account key for the secret.
    /// - Returns: The decoded string or nil if the item does not exist.
    public func loadSecretString(key: String) throws -> String? {
        guard let data = try loadSecret(key: key) else {
            return nil
        }
        guard let string = String(data: data, encoding: .utf8) else {
            throw KeychainError.invalidData
        }
        return string
    }
}
