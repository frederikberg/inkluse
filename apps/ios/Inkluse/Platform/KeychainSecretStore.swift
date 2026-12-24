import Foundation
import InkluseKit
import Security

/// The phone's secrets, one Keychain item each, in this app's default access group. Every item is
/// bound to this device and never syncs; its protection class comes from `SecretItem`.
struct KeychainSecretStore: SecretStore {
    let service: String

    /// The status of the last failed call, for the debug bridge.
    nonisolated(unsafe) static var lastFailure: OSStatus?

    private func query(_ item: SecretItem) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: item.rawValue,
            kSecAttrSynchronizable as String: false,
        ]
    }

    /// Only `errSecItemNotFound` means the item is not there. Every other failure, such as
    /// `errSecInteractionNotAllowed` while the phone is locked, is a read the system refused.
    func fetch(_ item: SecretItem) -> Stored<Data> {
        var query = query(item)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let data = result as? Data else { return .unreadable }
            return .found(data)
        case errSecItemNotFound:
            return .notFound
        default:
            Self.lastFailure = status
            return .unreadable
        }
    }

    /// Replaces the item in place, so no moment exists in which it is gone; adds it where it is
    /// not there yet.
    @discardableResult
    func write(_ data: Data?, for item: SecretItem) -> Bool {
        guard let data else {
            let status = SecItemDelete(query(item) as CFDictionary)
            if status != errSecSuccess && status != errSecItemNotFound { Self.lastFailure = status }
            return status == errSecSuccess || status == errSecItemNotFound
        }
        let accessible =
            switch item.protection {
            case .afterFirstUnlockThisDeviceOnly: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            case .whenUnlockedThisDeviceOnly: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            }
        let update: [String: Any] = [kSecValueData as String: data, kSecAttrAccessible as String: accessible]
        var status = SecItemUpdate(query(item) as CFDictionary, update as CFDictionary)
        if status == errSecItemNotFound {
            var add = query(item)
            add.merge(update) { _, new in new }
            status = SecItemAdd(add as CFDictionary, nil)
        }
        if status != errSecSuccess { Self.lastFailure = status }
        return status == errSecSuccess
    }

    /// Whether this build can keep items at all. An unsigned simulator build has no entitlements
    /// and the Keychain refuses it every write.
    func isUsable() -> Bool {
        let probe = SecretItem.signIn
        let probeService = KeychainSecretStore(service: service + ".probe")
        guard probeService.write(Data("probe".utf8), for: probe) else { return false }
        let readBack = probeService.read(probe)
        probeService.write(nil, for: probe)
        return readBack != nil
    }
}
