import Foundation

/// What setup has reached, kept in a file beside the engine's state (excluded from device
/// backups). Secrets live in the `SecretStore`; this holds none.
public struct SetupProgress: Codable, Equatable, Sendable {
    public enum Choice: String, Codable, Sendable {
        case create
        case existing
    }

    public struct EnrolledInfo: Codable, Equatable, Sendable {
        public var anchor: String
        public var deviceId: String
        public var directoryVersion: UInt64
        public var generation: UInt32
    }

    public var vaultURL: String?
    public var choice: Choice?
    /// The archive the sign-in already belongs to, whose key the person pastes.
    public var expectedAnchor: String?
    /// The archive key in the interim item is the right one: pasted back, or pasted and matched.
    public var keyConfirmed = false
    /// The device id a deleted and reinstalled app left behind; enrolment stops watching it
    /// without asking.
    public var previousDeviceId: String?
    public var enrolled: EnrolledInfo?
    public var firstImportStarted = false
    /// Leave out chats with disappearing messages on.
    public var skipDisappearing = false
    /// Upload media on mobile data too.
    public var mediaOnMobileData = false
    /// When this phone signed in, and how many days the server says a sign-in lasts (`nil` where
    /// it does not say).
    public var signedInAt: Date?
    public var signInDays: Int?
    /// The archive this phone belonged to before it was set up again; the device-list memory in
    /// the state directory is that archive's.
    public var previousAnchor: String?
    /// When the newest setup step was completed (sign-in, archive, Signal's folder, recovery key):
    /// the setup reminder is due a while after it.
    public var lastStepAt: Date?
    /// A check found Signal writing into the folder Inkluse reads.
    public var signalFolderSeen = false

    public init() {}

    private enum CodingKeys: String, CodingKey {
        case vaultURL, choice, expectedAnchor, keyConfirmed, previousDeviceId, enrolled, firstImportStarted
        case skipDisappearing, mediaOnMobileData, signedInAt, signInDays, previousAnchor, lastStepAt
        case signalFolderSeen
    }

    /// Every field may be missing: a file written by another version of the app reads, each
    /// absent field at its default, rather than reading as no setup at all.
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        vaultURL = try c.decodeIfPresent(String.self, forKey: .vaultURL)
        choice = try c.decodeIfPresent(Choice.self, forKey: .choice)
        expectedAnchor = try c.decodeIfPresent(String.self, forKey: .expectedAnchor)
        keyConfirmed = try c.decodeIfPresent(Bool.self, forKey: .keyConfirmed) ?? false
        previousDeviceId = try c.decodeIfPresent(String.self, forKey: .previousDeviceId)
        enrolled = try c.decodeIfPresent(EnrolledInfo.self, forKey: .enrolled)
        firstImportStarted = try c.decodeIfPresent(Bool.self, forKey: .firstImportStarted) ?? false
        skipDisappearing = try c.decodeIfPresent(Bool.self, forKey: .skipDisappearing) ?? false
        mediaOnMobileData = try c.decodeIfPresent(Bool.self, forKey: .mediaOnMobileData) ?? false
        signedInAt = try c.decodeIfPresent(Date.self, forKey: .signedInAt)
        signInDays = try c.decodeIfPresent(Int.self, forKey: .signInDays)
        previousAnchor = try c.decodeIfPresent(String.self, forKey: .previousAnchor)
        lastStepAt = try c.decodeIfPresent(Date.self, forKey: .lastStepAt)
        signalFolderSeen = try c.decodeIfPresent(Bool.self, forKey: .signalFolderSeen) ?? false
    }

    /// When the sign-in ends, where the server states its length.
    public var signInEndsAt: Date? {
        guard let signedInAt, let signInDays else { return nil }
        return signedInAt.addingTimeInterval(TimeInterval(signInDays) * 86_400)
    }

    /// Ready for runs: enrolled and the first import asked for.
    public var isComplete: Bool { enrolled != nil && firstImportStarted }

    /// While a setup begun with a sign-in is not through, when its newest step was completed: what
    /// the setup reminder counts from. A setup an earlier version recorded no step time for counts
    /// from its sign-in.
    public var unfinishedSince: Date? {
        guard !firstImportStarted, vaultURL != nil else { return nil }
        return lastStepAt ?? signedInAt
    }
}

public protocol ProgressStore: Sendable {
    func fetch() -> Stored<SetupProgress>
    /// `nil` removes it.
    func save(_ progress: SetupProgress?)
}

extension ProgressStore {
    /// The setup reached, `nil` when there is none or it could not be read.
    public func load() -> SetupProgress? { fetch().value }
}

public final class FileProgressStore: ProgressStore, @unchecked Sendable {
    private let url: URL
    private let lock = NSLock()

    public init(url: URL) { self.url = url }

    public func fetch() -> Stored<SetupProgress> {
        lock.withLock {
            guard FileManager.default.fileExists(atPath: url.path) else { return .notFound }
            guard let data = try? Data(contentsOf: url),
                let progress = try? JSONDecoder().decode(SetupProgress.self, from: data)
            else { return .unreadable }
            return .found(progress)
        }
    }

    public func save(_ progress: SetupProgress?) {
        lock.withLock {
            guard let progress else {
                try? FileManager.default.removeItem(at: url)
                return
            }
            try? FileManager.default.createDirectory(
                at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            if let data = try? JSONEncoder().encode(progress) { try? data.write(to: url, options: .atomic) }
        }
    }
}

public final class MemoryProgressStore: ProgressStore, @unchecked Sendable {
    private let lock = NSLock()
    private var value: SetupProgress?
    public init(_ value: SetupProgress? = nil) { self.value = value }
    public func fetch() -> Stored<SetupProgress> { lock.withLock { value.map { .found($0) } ?? .notFound } }
    public func save(_ progress: SetupProgress?) { lock.withLock { value = progress } }
}

/// Runs blocking engine work away from the main actor.
func offMain<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
    try await Task.detached(priority: .userInitiated) { try work() }.value
}
