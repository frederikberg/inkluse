import Foundation

/// The secrets the phone keeps, each one Keychain item. Their protection is part of the item, so
/// every store (the Keychain in the app, memory in tests) reads it from here.
public enum SecretItem: String, CaseIterable, Sendable, Codable {
    /// The sign-in's token set.
    case signIn
    /// This device's signing key and id.
    case deviceKey
    /// The archive key, only between its creation (or its paste) and the end of setup.
    case interimArchiveKey
    case readKey
    /// Signal's backup key, derived from Signal's recovery key, which itself is never kept.
    case signalBackupKey

    public enum Protection: Sendable, Equatable {
        /// Readable once the phone has been unlocked after a restart, also while locked again: the
        /// nightly run needs it on a locked phone.
        case afterFirstUnlockThisDeviceOnly
        /// Readable only while the phone is unlocked.
        case whenUnlockedThisDeviceOnly
    }

    public var protection: Protection {
        self == .interimArchiveKey ? .whenUnlockedThisDeviceOnly : .afterFirstUnlockThisDeviceOnly
    }
}

/// What a store answered for one thing it keeps. "Not there" and "could not be read" are kept
/// apart: only the first may lead to anything being erased, the second is a moment in which the
/// system refuses the read (a locked phone, a busy Keychain) and says nothing about the item.
public enum Stored<Value> {
    case found(Value)
    case notFound
    case unreadable

    public var value: Value? {
        if case .found(let value) = self { return value }
        return nil
    }

    func map<Other>(_ transform: (Value) -> Other?) -> Stored<Other> {
        switch self {
        case .found(let value): transform(value).map { .found($0) } ?? .unreadable
        case .notFound: .notFound
        case .unreadable: .unreadable
        }
    }
}

extension Stored: Equatable where Value: Equatable {}
extension Stored: Sendable where Value: Sendable {}

public protocol SecretStore: Sendable {
    func fetch(_ item: SecretItem) -> Stored<Data>
    /// `nil` removes the item. Returns whether the store holds what was asked; a removal of an
    /// item that is not there succeeds.
    @discardableResult func write(_ data: Data?, for item: SecretItem) -> Bool
}

extension SecretStore {
    /// The item's bytes, `nil` when it is not there or could not be read.
    public func read(_ item: SecretItem) -> Data? { fetch(item).value }

    public func readString(_ item: SecretItem) -> String? {
        read(item).flatMap { String(data: $0, encoding: .utf8) }
    }

    /// An item that is there but does not decode counts as unreadable, never as missing.
    public func fetchJSON<T: Decodable>(_ type: T.Type, _ item: SecretItem) -> Stored<T> {
        fetch(item).map { try? JSONDecoder().decode(T.self, from: $0) }
    }

    @discardableResult public func writeString(_ text: String?, for item: SecretItem) -> Bool {
        write(text.map { Data($0.utf8) }, for: item)
    }

    public func readJSON<T: Decodable>(_ type: T.Type, _ item: SecretItem) -> T? {
        fetchJSON(type, item).value
    }

    @discardableResult public func writeJSON<T: Encodable>(_ value: T?, for item: SecretItem) -> Bool {
        write(value.flatMap { try? JSONEncoder().encode($0) }, for: item)
    }

    /// Whether every item is gone.
    @discardableResult public func wipeAll() -> Bool {
        SecretItem.allCases.map { write(nil, for: $0) }.allSatisfy { $0 }
    }
}

/// This device's keys as stored.
public struct StoredDeviceKey: Codable, Sendable, Equatable {
    public var secret: Data
    public var id: String
    public init(secret: Data, id: String) {
        self.secret = secret
        self.id = id
    }
}

/// Secrets in memory: tests, and fixture runs where the Keychain is not reachable.
public final class MemorySecretStore: SecretStore, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [SecretItem: Data] = [:]

    public init() {}

    public func fetch(_ item: SecretItem) -> Stored<Data> {
        lock.withLock { items[item].map { .found($0) } ?? .notFound }
    }

    @discardableResult public func write(_ data: Data?, for item: SecretItem) -> Bool {
        lock.withLock { items[item] = data }
        return true
    }
}

/// Secrets in one JSON file. Only for fixture runs of an unsigned simulator build, whose Keychain
/// refuses every write for want of an entitlement; nothing else may use it.
public final class FileSecretStore: SecretStore, @unchecked Sendable {
    private let url: URL
    private let lock = NSLock()

    public init(url: URL) { self.url = url }

    public func fetch(_ item: SecretItem) -> Stored<Data> {
        lock.withLock {
            switch load() {
            case .found(let items): items[item.rawValue].map { .found($0) } ?? .notFound
            case .notFound: .notFound
            case .unreadable: .unreadable
            }
        }
    }

    @discardableResult public func write(_ data: Data?, for item: SecretItem) -> Bool {
        lock.withLock {
            var all: [String: Data]
            switch load() {
            case .found(let items): all = items
            case .notFound: all = [:]
            case .unreadable: return false
            }
            all[item.rawValue] = data
            guard let encoded = try? JSONEncoder().encode(all) else { return false }
            return (try? encoded.write(to: url, options: .atomic)) != nil
        }
    }

    private func load() -> Stored<[String: Data]> {
        guard FileManager.default.fileExists(atPath: url.path) else { return .notFound }
        guard let data = try? Data(contentsOf: url),
            let items = try? JSONDecoder().decode([String: Data].self, from: data)
        else { return .unreadable }
        return .found(items)
    }
}
