import Foundation

// The import library's binding surface, as the app programs against it. The library does every
// piece of cryptography, all HTTP to the vault and the import itself; this protocol is its shape
// in Swift, and two things implement it: `FakeEngine` here, which plays every state from a script,
// and the app's adapter over the generated bindings.
//
// Every call is blocking, as the library's are: call them from a worker, never from the main
// actor. Keys cross as arguments per call; nothing here keeps one.

/// What the library calls back into for a sign-in token. The app owns OIDC and the refresh.
public protocol TokenProvider: Sendable {
    /// A current access token. `forceRefresh` is set after the vault refused the previous one.
    func token(forceRefresh: Bool) throws -> String
}

/// Progress of a run, called from the run's own thread.
public protocol RunListener: Sendable {
    func progress(phase: RunPhase, done: UInt64, total: UInt64, bytesSent: UInt64, bytesTotal: UInt64)
}

/// A folder the library reads Signal's backup from. iOS uses the library's own path source.
public protocol Source: Sendable {
    func list(dir: String) throws -> [SourceEntry]
    /// A read-only file descriptor the library adopts and closes.
    func open(path: String) throws -> Int32
}

public struct SourceEntry: Sendable, Equatable {
    public var name: String
    public var size: UInt64
    public var isDir: Bool

    public init(name: String, size: UInt64, isDir: Bool) {
        self.name = name
        self.size = size
        self.isDir = isDir
    }
}

public protocol Engine: Sendable {
    // Keys: pure, no I/O.
    func newArchiveKey() throws -> String
    func parseArchiveKey(_ text: String) throws -> ArchiveKeyInfo
    /// The paste-back check, constant time in the library. A text that is not a key is not the
    /// same key.
    func sameArchiveKey(_ a: String, _ b: String) -> Bool
    func signalBackupKey(recoveryKey: String) throws -> Data
    /// Seconds: two hash-based key generations.
    func newDevice() throws -> DeviceKeys

    // Setup and owner acts: network. The archive key is an argument and is zeroised on return.
    func myArchives(vaultURL: String, tokens: any TokenProvider) throws -> [ArchiveSummary]
    func look(vaultURL: String, archiveKey: String, tokens: any TokenProvider) throws -> ArchiveState
    /// Creates the archive when none exists; a device already listed is left as it is; any
    /// `revoke` among `others` starts a new generation.
    func enrol(_ request: EnrolRequest, tokens: any TokenProvider) throws -> Enrolled
    /// A read key for the current generation. Signs nothing.
    func issueReadKey(vaultURL: String, archiveKey: String, stateDir: String, tokens: any TokenProvider) throws
        -> String
    /// Starts a new generation and returns its read key.
    func rotate(vaultURL: String, archiveKey: String, stateDir: String, tokens: any TokenProvider) throws -> String
    func retire(
        vaultURL: String, archiveKey: String, stateDir: String, device: String, action: OtherDeviceAction,
        tokens: any TokenProvider
    ) throws -> ArchiveState

    // Runs. `software` names the app and its version in the device's records.
    func importer(stateDir: String, software: String) throws -> any Importer
    func pathSource(root: String) -> any Source
}

public protocol Importer: AnyObject, Sendable {
    /// Blocks until the run ends: done, cancelled, out of budget or failed. Every ending closes
    /// with a checkpoint, so a later run continues where this one stopped.
    func run(
        keys: RunKeys, source: any Source, tokens: any TokenProvider, listener: any RunListener, mode: RunMode
    ) throws -> RunOutcome
    /// Ends a run in progress: closes the connection in use; `run` then returns `.cancelled`. A
    /// cancel with no run in progress ends a run that starts within seconds.
    func cancel()
    /// `cancel` because the system ended the time it granted (a background task expired). Runs
    /// ended so before they get any further end, after a few in a row, with `.budgetTooShort`; a
    /// person's own cancel never does.
    func expire()
    /// Forgets what the runs kept for the device they wrote as: its writer, the index and the run
    /// state; the memory of the device list stays. For a phone set up again under a new device
    /// key. Throws `.busy` while a run is in progress.
    func forgetDevice() throws
    /// From the state directory alone: no key, no network.
    func status(now: Date) throws -> LocalStatus
    /// Remembers a run the app did not start because of what it found itself (`.invalidKey` for a
    /// key missing from the keychain): the status then says it and notifies as after a run that
    /// failed so. `detail` goes into the diagnostic and names no content. Throws `.busy` while a
    /// run is in progress.
    func rememberFailure(reason: RunReason, detail: String) throws
}

/// Errors the library reports. Their text names the rule that failed, never content.
public enum EngineError: Error, Equatable, Sendable {
    /// A pasted key or recovery key is not in the right shape; the text says what is wrong.
    case invalidKey(String)
    /// The vault refused the sign-in even after a fresh token.
    case signedOut
    /// The vault could not be reached or did not answer sensibly.
    case unavailable(String)
    /// The vault or the archive refused the act; the text says why.
    case refused(String)
    /// Another device started a new key generation; the archive key is needed to continue.
    case rotatedElsewhere
    /// A run of this importer is already in progress.
    case busy
    /// The phone's own storage failed, or a defect; the text names the rule, never content.
    case failed(String)
}

// MARK: Keys

public struct ArchiveKeyInfo: Sendable, Equatable {
    /// Identifies the archive the key belongs to (lowercase hex).
    public var anchor: String
    public init(anchor: String) { self.anchor = anchor }
}

public struct DeviceKeys: Sendable, Equatable {
    public var deviceSecret: Data
    public var deviceId: String
    public init(deviceSecret: Data, deviceId: String) {
        self.deviceSecret = deviceSecret
        self.deviceId = deviceId
    }
}

// MARK: Archives and devices

public struct ArchiveSummary: Sendable, Equatable {
    public var anchor: String
    public var role: String
    /// `nil` when the vault does not state it.
    public var createdAt: Date?
    public init(anchor: String, role: String, createdAt: Date?) {
        self.anchor = anchor
        self.role = role
        self.createdAt = createdAt
    }
}

public struct ArchiveState: Sendable, Equatable {
    public var exists: Bool
    public var directoryVersion: UInt64
    public var generation: UInt32
    public var devices: [ArchiveDevice]

    public init(exists: Bool, directoryVersion: UInt64, generation: UInt32, devices: [ArchiveDevice]) {
        self.exists = exists
        self.directoryVersion = directoryVersion
        self.generation = generation
        self.devices = devices
    }
}

public struct ArchiveDevice: Sendable, Equatable, Identifiable {
    public var id: String
    /// What the device said it runs, such as "Inkluse for iPhone 0.2.0 (iPhone)"; `nil` where the
    /// vault's summary does not show it.
    public var software: String?
    public var enrolledAt: Date
    public var watched: Bool
    /// Lost: its records after its last valid seal are not believed.
    public var revoked: Bool
    public var lastCheckpointAt: Date?
    public var lastSealAt: Date?
    /// `nil` where that is not known without reading the device's records.
    public var recordsAfterLastSeal: UInt64?

    public init(
        id: String, software: String?, enrolledAt: Date, watched: Bool, revoked: Bool = false, lastCheckpointAt: Date?,
        lastSealAt: Date?, recordsAfterLastSeal: UInt64?
    ) {
        self.id = id
        self.software = software
        self.enrolledAt = enrolledAt
        self.watched = watched
        self.revoked = revoked
        self.lastCheckpointAt = lastCheckpointAt
        self.lastSealAt = lastSealAt
        self.recordsAfterLastSeal = recordsAfterLastSeal
    }
}

/// The two answers that sign something about another device. "Still in use" signs nothing and is
/// therefore not sent.
public enum OtherDeviceAction: String, Sendable, Equatable, Codable {
    case stopWatching
    case revoke
}

public struct OtherDevice: Sendable, Equatable {
    public var device: String
    public var action: OtherDeviceAction
    public init(device: String, action: OtherDeviceAction) {
        self.device = device
        self.action = action
    }
}

public struct EnrolRequest: Sendable, Equatable {
    public var vaultURL: String
    public var archiveKey: String
    public var deviceSecret: Data
    public var stateDir: String
    public var others: [OtherDevice]
    /// The vault's invite code, for a sign-in that is not the vault's operator and creates the
    /// archive.
    public var inviteCode: String?

    public init(
        vaultURL: String, archiveKey: String, deviceSecret: Data, stateDir: String, others: [OtherDevice],
        inviteCode: String? = nil
    ) {
        self.vaultURL = vaultURL
        self.archiveKey = archiveKey
        self.deviceSecret = deviceSecret
        self.stateDir = stateDir
        self.others = others
        self.inviteCode = inviteCode
    }
}

public struct Enrolled: Sendable, Equatable {
    public var readKey: String
    public var deviceId: String
    public var directoryVersion: UInt64
    public var generation: UInt32

    public init(readKey: String, deviceId: String, directoryVersion: UInt64, generation: UInt32) {
        self.readKey = readKey
        self.deviceId = deviceId
        self.directoryVersion = directoryVersion
        self.generation = generation
    }
}

// MARK: Runs

public struct RunKeys: Sendable, Equatable {
    public var readKey: String
    public var deviceSecret: Data
    public var signalBackupKey: Data

    public init(readKey: String, deviceSecret: Data, signalBackupKey: Data) {
        self.readKey = readKey
        self.deviceSecret = deviceSecret
        self.signalBackupKey = signalBackupKey
    }
}

public enum RunMode: Sendable, Equatable {
    /// Reads Signal's folder and reports what it found; uploads nothing.
    case check
    /// `budgetSeconds` nil runs until done or cancelled. `skipDisappearing` leaves out messages of
    /// chats with disappearing messages on.
    case importing(meteredOK: Bool, budgetSeconds: UInt32?, pastBreaker: Bool, skipDisappearing: Bool)
}

public enum RunPhase: String, Sendable, Equatable, Codable {
    case scanning, text, media, sealing
}

public enum RunResult: String, Sendable, Equatable, Codable {
    case ok
    /// Text is archived; media waits (for Signal to finish, for Wi-Fi, for the next run).
    case okMediaWaiting
    /// Nothing to do yet: no complete backup from Signal.
    case waiting
    /// Ended on its budget or by the system with work left; the next run continues.
    case unfinished
    case cancelled
    case failed
}

/// Why a run ended the way it did, where the person may need to know.
public enum RunReason: String, Sendable, Equatable, Codable, CaseIterable {
    /// Signal has not written a backup into the folder yet.
    case noBackup
    /// The newest backup has no completion marker yet.
    case signalStillWriting
    /// More known messages would change than the import accepts without asking.
    case breaker
    /// Another device started a new key generation; this read key cannot seal for it.
    case rotatedElsewhere
    /// Media waits for an unmetered network.
    case meteredNetwork
    /// This device is revoked in the archive's device list.
    case revoked
    /// Signal's folder is gone or cannot be listed.
    case cannotReadFolder
    /// Files exist but cannot be opened while the phone is locked.
    case cannotReadWhileLocked
    /// Signal's backup does not open with the stored backup key.
    case wrongSignalKey
    /// The vault refused the sign-in.
    case signedOut
    /// The vault could not be reached.
    case vaultUnreachable
    /// The vault refused a write or answered something that does not verify.
    case vaultRefused
    /// A file of Signal's backup changed or disappeared during the run.
    case sourceChanged
    /// The backup broke a rule of the reader; the diagnostic says which.
    case unreadableBackup
    /// The run archived what it could read and left out what the reader refused
    /// (`LocalStatus.framesLeftOut`); an update of the app reads it from Signal's next backup.
    case framesLeftOut
    /// Runs in the background end before getting any further: a run while the app is open goes on
    /// from there.
    case budgetTooShort
    /// The run could not write its files on this phone (storage full, a file that cannot be
    /// written); the diagnostic says what failed.
    case storageFailed
    /// A key the app holds does not hold together or is of another archive.
    case invalidKey
    /// The permission to read Signal's folder was withdrawn.
    case folderAccessLost
    /// The server has no room for what the run sends: the archive's quota or the server's own
    /// storage is full (`LocalStatus.archiveFull`).
    case archiveFull
}

public struct RunOutcome: Sendable, Equatable {
    public var result: RunResult
    public var reason: RunReason?
    public var report: RunReport
    /// A content-free description of a failure, made to be shared as it is.
    public var diagnostic: String?

    public init(result: RunResult, reason: RunReason?, report: RunReport, diagnostic: String?) {
        self.result = result
        self.reason = reason
        self.report = report
        self.diagnostic = diagnostic
    }
}

public struct RunReport: Sendable, Equatable {
    /// When Signal wrote the backup this run read.
    public var snapshotWrittenAt: Date?
    public var messagesNew: UInt64
    public var messagesChanged: UInt64
    public var mediaBytesSent: UInt64
    /// Parts of Signal's backup the reader refused: none of them is archived.
    public var framesRefused: UInt64
    /// Attachments the vault refused; the next run tries them again.
    public var mediaRefused: UInt64
    /// Set by a check that found a complete backup.
    public var firstLook: FirstLook?

    public init(
        snapshotWrittenAt: Date? = nil, messagesNew: UInt64 = 0, messagesChanged: UInt64 = 0,
        mediaBytesSent: UInt64 = 0, framesRefused: UInt64 = 0, mediaRefused: UInt64 = 0, firstLook: FirstLook? = nil
    ) {
        self.snapshotWrittenAt = snapshotWrittenAt
        self.messagesNew = messagesNew
        self.messagesChanged = messagesChanged
        self.mediaBytesSent = mediaBytesSent
        self.framesRefused = framesRefused
        self.mediaRefused = mediaRefused
        self.firstLook = firstLook
    }
}

/// What a check found in a complete backup, before anything is uploaded.
public struct FirstLook: Sendable, Equatable {
    public var messages: UInt64
    public var chats: UInt64
    public var firstMessageAt: Date?
    public var lastMessageAt: Date?
    public var attachments: UInt64
    public var attachmentBytes: UInt64
    /// Attachments the backup names but does not hold (never downloaded, or offloaded by Signal).
    public var attachmentsMissing: UInt64
    /// What Signal's backup takes on this phone.
    public var signalBackupBytes: UInt64
    public var disappearingChats: UInt64
    public var disappearingMessages: UInt64
    /// `nil` where Signal does not state it.
    public var signalVersion: String?
    /// What the archive stores at the server against its quota; `nil` when the server states no
    /// quota or could not be asked.
    public var archiveRoom: ArchiveRoom?

    public init(
        messages: UInt64, chats: UInt64, firstMessageAt: Date?, lastMessageAt: Date?, attachments: UInt64,
        attachmentBytes: UInt64, attachmentsMissing: UInt64, signalBackupBytes: UInt64, disappearingChats: UInt64,
        disappearingMessages: UInt64, signalVersion: String?, archiveRoom: ArchiveRoom? = nil
    ) {
        self.messages = messages
        self.chats = chats
        self.firstMessageAt = firstMessageAt
        self.lastMessageAt = lastMessageAt
        self.attachments = attachments
        self.attachmentBytes = attachmentBytes
        self.attachmentsMissing = attachmentsMissing
        self.signalBackupBytes = signalBackupBytes
        self.disappearingChats = disappearingChats
        self.disappearingMessages = disappearingMessages
        self.signalVersion = signalVersion
        self.archiveRoom = archiveRoom
    }
}

/// An archive's stored bytes against its quota at the server.
public struct ArchiveRoom: Sendable, Equatable, Codable {
    public var usedBytes: UInt64
    public var quotaBytes: UInt64

    public init(usedBytes: UInt64, quotaBytes: UInt64) {
        self.usedBytes = usedBytes
        self.quotaBytes = quotaBytes
    }

    /// What is left; none once the archive holds its quota or more.
    public var leftBytes: UInt64 { quotaBytes > usedBytes ? quotaBytes - usedBytes : 0 }
}

/// What the server said when a run ended with `.archiveFull`.
public struct ArchiveFull: Sendable, Equatable, Codable {
    /// `quota_exceeded` (the archive's quota) or `storage_full` (the server's own storage).
    public var code: String
    /// The archive's numbers, where the server could be asked for them.
    public var room: ArchiveRoom?

    public init(code: String, room: ArchiveRoom?) {
        self.code = code
        self.room = room
    }
}

// MARK: Local status

public struct LocalStatus: Sendable, Equatable {
    /// The time of this device's newest checkpoint: every run moves it.
    public var phoneClock: Date?
    /// When Signal wrote the newest backup whose text is archived.
    public var sourceClock: Date?
    public var lastResult: RunResult?
    public var reason: RunReason?
    public var waiting: Waiting
    public var breaker: Breaker?
    public var notify: Notify
    /// Parts of the last backup read through that the reader refused, so the archive lacks them.
    public var framesLeftOut: UInt64
    /// The newest diagnostic a run made, kept across app starts until a run ends well: what Share
    /// diagnostic shares.
    public var diagnostic: String?
    /// Each clock against the judge's thresholds now; `nil` before the first run.
    public var phoneClockLevel: ClockLevel?
    public var sourceClockLevel: ClockLevel?
    /// Set while `reason` is `.archiveFull`.
    public var archiveFull: ArchiveFull?

    public init(
        phoneClock: Date?, sourceClock: Date?, lastResult: RunResult?, reason: RunReason?, waiting: Waiting,
        breaker: Breaker?, notify: Notify, framesLeftOut: UInt64 = 0, diagnostic: String? = nil,
        phoneClockLevel: ClockLevel? = nil, sourceClockLevel: ClockLevel? = nil, archiveFull: ArchiveFull? = nil
    ) {
        self.phoneClock = phoneClock
        self.sourceClock = sourceClock
        self.lastResult = lastResult
        self.reason = reason
        self.waiting = waiting
        self.breaker = breaker
        self.notify = notify
        self.framesLeftOut = framesLeftOut
        self.diagnostic = diagnostic
        self.phoneClockLevel = phoneClockLevel
        self.sourceClockLevel = sourceClockLevel
        self.archiveFull = archiveFull
    }

    /// A clock's age against the judge's thresholds.
    public enum ClockLevel: String, Sendable, Equatable, Codable {
        case fresh
        /// Older than the warning threshold.
        case warning
        /// Older than the alarm threshold: its notification is due.
        case alarm
    }

    public static let empty = LocalStatus(
        phoneClock: nil, sourceClock: nil, lastResult: nil, reason: nil,
        waiting: Waiting(messages: 0, mediaBytes: 0, forSignal: false), breaker: nil,
        notify: Notify(sourceStaleAt: nil, notRunningAt: nil, needsYou: nil, repeatEvery: 0, setupReminderAfter: 0))

    public struct Waiting: Sendable, Equatable {
        public var messages: UInt64
        public var mediaBytes: UInt64
        /// The media waits for Signal (an unfinished backup), not for this app.
        public var forSignal: Bool
        public init(messages: UInt64, mediaBytes: UInt64, forSignal: Bool) {
            self.messages = messages
            self.mediaBytes = mediaBytes
            self.forSignal = forSignal
        }
    }

    public struct Breaker: Sendable, Equatable {
        public var known: UInt64
        public var changed: UInt64
        public init(known: UInt64, changed: UInt64) {
            self.known = known
            self.changed = changed
        }
    }

    /// When each notification is due. The library's judge decides; the app schedules: each is due
    /// at its time and again every `repeatEvery` while the status names it, and a time already
    /// past is due now.
    public struct Notify: Sendable, Equatable {
        public var sourceStaleAt: Date?
        /// Which text the source-stale notification carries.
        public var sourceStale: SourceStale
        public var notRunningAt: Date?
        /// A state only the person can end.
        public var needsYou: RunReason?
        /// When `needsYou` began to stand.
        public var needsYouAt: Date?
        public var repeatEvery: TimeInterval
        /// How long after the newest setup step a setup left before Start import is reminded of,
        /// then every `repeatEvery`; 0 where no status could be read.
        public var setupReminderAfter: TimeInterval

        public init(
            sourceStaleAt: Date?, sourceStale: SourceStale = .noNewBackup, notRunningAt: Date?, needsYou: RunReason?,
            needsYouAt: Date? = nil, repeatEvery: TimeInterval, setupReminderAfter: TimeInterval = 0
        ) {
            self.sourceStaleAt = sourceStaleAt
            self.sourceStale = sourceStale
            self.notRunningAt = notRunningAt
            self.needsYou = needsYou
            self.needsYouAt = needsYouAt
            self.repeatEvery = repeatEvery
            self.setupReminderAfter = setupReminderAfter
        }
    }

    /// Why the archived backup may grow old.
    public enum SourceStale: String, Sendable, Equatable, Codable {
        /// The last run found no newer backup: Signal is not making backups.
        case noNewBackup
        /// The last run did not get through the newest backup: the import is behind.
        case importBehind
    }
}
