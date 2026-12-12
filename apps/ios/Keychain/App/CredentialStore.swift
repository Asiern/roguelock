import CryptoKit
import Foundation
import Security

/// Lock credentials kept in the iOS Keychain (PROTOCOL.md §8): the device PSK
/// for the AEAD channel and the user key for LOCK/UNLOCK proofs.
///
/// Items are stored as `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`: not
/// readable while the device is locked, and never included in backups or
/// migrated to another device.
enum CredentialStore {
    private static let service = "asiern.Keychain.lock"

    enum Item: String {
        case devicePSK = "device-psk"
        case userKey = "user-key"
    }

    // Development-only credentials matching RogueLock's defaults. They are
    // public; a real app would receive per-device credentials at enrolment.
    static let developmentUserId: UInt16 = 1
    private static let developmentPSK = Data((0x00..<0x20).map { UInt8($0) })
    private static let developmentUserKey = Data((0x20..<0x40).map { UInt8($0) })

    /// Seeds the development credentials the first time the app runs.
    static func provisionDevelopmentCredentialsIfNeeded() throws {
        if try read(.devicePSK) == nil { try write(.devicePSK, developmentPSK) }
        if try read(.userKey) == nil { try write(.userKey, developmentUserKey) }
    }

    static func key(_ item: Item) throws -> SymmetricKey {
        guard let data = try read(item) else { throw CredentialError.missing(item.rawValue) }
        return SymmetricKey(data: data)
    }

    static func write(_ item: Item, _ value: Data) throws {
        let query = baseQuery(item)
        SecItemDelete(query as CFDictionary)
        var attributes = query
        attributes[kSecValueData as String] = value
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else { throw CredentialError.keychain(status) }
    }

    static func read(_ item: Item) throws -> Data? {
        var query = baseQuery(item)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess: return result as? Data
        case errSecItemNotFound: return nil
        default: throw CredentialError.keychain(status)
        }
    }

    private static func baseQuery(_ item: Item) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: item.rawValue,
        ]
    }
}

enum CredentialError: Error, LocalizedError {
    case missing(String)
    case keychain(OSStatus)

    var errorDescription: String? {
        switch self {
        case .missing(let name): "Credential \(name) is not provisioned"
        case .keychain(let status): "Keychain error \(status)"
        }
    }
}
