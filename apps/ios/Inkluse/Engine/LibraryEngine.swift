import Foundation
import InkluseKit
import InkluseMobile

// The import library behind the app's `Engine`: every call goes to the generated bindings of
// crates/mobile, which hold all cryptography, all requests to the vault and the import itself.
// This file only translates names, records and errors between the two Swift surfaces. Both
// modules declare most of these names, so every type is named with its module.
//
// Every call blocks, as the library's do: the callers run them off the main actor.

/// The engine over the import library.
final class LibraryEngine: InkluseKit.Engine {
    private let deviceName: String
    #if DEBUG
        /// Debug builds only: a walk holds the first run that reaches its media there.
        let mediaHold = MediaHold()
    #endif

    /// - Parameter deviceName: the model name the vault lists this sign-in under.
    init(deviceName: String) {
        self.deviceName = deviceName
    }

    // MARK: Keys

    func newArchiveKey() throws -> String {
        try translating { try InkluseMobile.newArchiveKey() }
    }

    func parseArchiveKey(_ text: String) throws -> InkluseKit.ArchiveKeyInfo {
        let info = try translating { try InkluseMobile.parseArchiveKey(text: text) }
        return InkluseKit.ArchiveKeyInfo(anchor: info.anchor)
    }

    func sameArchiveKey(_ a: String, _ b: String) -> Bool {
        // The library answers a text that is not a key with `false`; an error would be a defect,
        // and a defect must not let a paste-back through.
        (try? InkluseMobile.sameArchiveKey(a: a, b: b)) ?? false
    }

    func signalBackupKey(recoveryKey: String) throws -> Data {
        try translating { try InkluseMobile.signalBackupKey(recoveryKeyText: recoveryKey) }
    }

    func newDevice() throws -> InkluseKit.DeviceKeys {
        let keys = try translating { try InkluseMobile.newDevice() }
        return InkluseKit.DeviceKeys(deviceSecret: keys.deviceSecret, deviceId: keys.deviceId)
    }

    // MARK: Setup and owner acts

    func myArchives(vaultURL: String, tokens: any InkluseKit.TokenProvider) throws -> [InkluseKit.ArchiveSummary] {
        let found = try translating { try InkluseMobile.myArchives(vaultUrl: vaultURL, tokens: bridge(tokens)) }
        return found.map { InkluseKit.ArchiveSummary(anchor: $0.anchor, role: $0.role, createdAt: $0.createdAt) }
    }

    func look(vaultURL: String, archiveKey: String, tokens: any InkluseKit.TokenProvider) throws
        -> InkluseKit.ArchiveState
    {
        Self.state(
            try translating {
                try InkluseMobile.look(vaultUrl: vaultURL, archiveKey: archiveKey, tokens: bridge(tokens))
            })
    }

    func enrol(_ request: InkluseKit.EnrolRequest, tokens: any InkluseKit.TokenProvider) throws -> InkluseKit.Enrolled {
        let enrolled = try translating {
            try InkluseMobile.enrol(
                request: InkluseMobile.EnrolRequest(
                    vaultUrl: request.vaultURL, archiveKey: request.archiveKey, deviceSecret: request.deviceSecret,
                    stateDir: request.stateDir,
                    others: request.others.map {
                        InkluseMobile.OtherDevice(device: $0.device, action: Self.action($0.action))
                    },
                    inviteCode: request.inviteCode),
                tokens: bridge(tokens))
        }
        return InkluseKit.Enrolled(
            readKey: enrolled.readKey, deviceId: enrolled.deviceId, directoryVersion: enrolled.directoryVersion,
            generation: enrolled.generation)
    }

    func issueReadKey(vaultURL: String, archiveKey: String, stateDir: String, tokens: any InkluseKit.TokenProvider)
        throws -> String
    {
        try translating {
            try InkluseMobile.issueReadKey(
                vaultUrl: vaultURL, archiveKey: archiveKey, stateDir: stateDir, tokens: bridge(tokens))
        }
    }

    func rotate(vaultURL: String, archiveKey: String, stateDir: String, tokens: any InkluseKit.TokenProvider) throws
        -> String
    {
        try translating {
            try InkluseMobile.rotate(
                vaultUrl: vaultURL, archiveKey: archiveKey, stateDir: stateDir, tokens: bridge(tokens))
        }
    }

    func retire(
        vaultURL: String, archiveKey: String, stateDir: String, device: String, action: InkluseKit.OtherDeviceAction,
        tokens: any InkluseKit.TokenProvider
    ) throws -> InkluseKit.ArchiveState {
        Self.state(
            try translating {
                try InkluseMobile.retire(
                    vaultUrl: vaultURL, archiveKey: archiveKey, stateDir: stateDir, device: device,
                    action: Self.action(action), tokens: bridge(tokens))
            })
    }

    // MARK: Runs

    func importer(stateDir: String, software: String) throws -> any InkluseKit.Importer {
        let importer = try translating { try InkluseMobile.Importer(stateDir: stateDir, software: software) }
        #if DEBUG
            return LibraryImporter(importer, engine: self, hold: mediaHold)
        #else
            return LibraryImporter(importer, engine: self)
        #endif
    }

    func pathSource(root: String) -> any InkluseKit.Source {
        LibrarySource(InkluseMobile.pathSource(root: root))
    }

    /// The app's sign-in as the library calls it.
    fileprivate func bridge(_ tokens: any InkluseKit.TokenProvider) -> any InkluseMobile.TokenProvider {
        Tokens(tokens, deviceName: deviceName)
    }

    // MARK: Records

    private static func action(_ action: InkluseKit.OtherDeviceAction) -> InkluseMobile.OtherDeviceAction {
        switch action {
        case .stopWatching: .stopWatching
        case .revoke: .revoke
        }
    }

    private static func state(_ state: InkluseMobile.ArchiveState) -> InkluseKit.ArchiveState {
        InkluseKit.ArchiveState(
            exists: state.exists, directoryVersion: state.directoryVersion, generation: state.generation,
            devices: state.devices.map {
                InkluseKit.ArchiveDevice(
                    id: $0.id, software: $0.software, enrolledAt: $0.enrolledAt, watched: $0.watched,
                    revoked: $0.revoked, lastCheckpointAt: $0.lastCheckpointAt, lastSealAt: $0.lastSealAt,
                    recordsAfterLastSeal: $0.recordsAfterLastSeal)
            })
    }
}

/// One importer over one state directory; the run controller keeps exactly one.
private final class LibraryImporter: InkluseKit.Importer {
    private let importer: InkluseMobile.Importer
    private let engine: LibraryEngine
    #if DEBUG
        private let hold: MediaHold

        init(_ importer: InkluseMobile.Importer, engine: LibraryEngine, hold: MediaHold) {
            self.importer = importer
            self.engine = engine
            self.hold = hold
        }
    #else
        init(_ importer: InkluseMobile.Importer, engine: LibraryEngine) {
            self.importer = importer
            self.engine = engine
        }
    #endif

    func run(
        keys: InkluseKit.RunKeys, source: any InkluseKit.Source, tokens: any InkluseKit.TokenProvider,
        listener: any InkluseKit.RunListener, mode: InkluseKit.RunMode
    ) throws -> InkluseKit.RunOutcome {
        #if DEBUG
            let progress = Progress(listener, hold: hold)
        #else
            let progress = Progress(listener)
        #endif
        let outcome = try translating {
            try importer.run(
                keys: InkluseMobile.RunKeys(
                    readKey: keys.readKey, deviceSecret: keys.deviceSecret, signalBackupKey: keys.signalBackupKey),
                source: LibrarySource.library(source), tokens: engine.bridge(tokens), listener: progress,
                mode: Self.mode(mode))
        }
        return Self.outcome(outcome)
    }

    func cancel() {
        importer.cancel()
        #if DEBUG
            hold.wake()
        #endif
    }

    func expire() {
        importer.expire()
        #if DEBUG
            hold.wake()
        #endif
    }

    func forgetDevice() throws {
        try translating { try importer.forgetDevice() }
    }

    func status(now: Date) throws -> InkluseKit.LocalStatus {
        Self.status(try translating { try importer.status(now: now) })
    }

    func rememberFailure(reason: InkluseKit.RunReason, detail: String) throws {
        try translating { try importer.rememberFailure(reason: Self.libraryReason(reason), detail: detail) }
    }

    // MARK: Records

    private static func mode(_ mode: InkluseKit.RunMode) -> InkluseMobile.RunMode {
        switch mode {
        case .check: .check
        case .importing(let meteredOK, let budget, let pastBreaker, let skipDisappearing):
            .import(
                meteredOk: meteredOK, budgetSeconds: budget, pastBreaker: pastBreaker,
                skipDisappearing: skipDisappearing)
        }
    }

    /// The library's result and reason in the app's terms: a cancelled run is the app's
    /// `.cancelled`; one out of budget is `.unfinished` and needs no reason.
    static func outcome(_ outcome: InkluseMobile.RunOutcome) -> InkluseKit.RunOutcome {
        let report = outcome.report
        let (result, reason) = resultAndReason(outcome.result, outcome.reason)
        return InkluseKit.RunOutcome(
            result: result, reason: reason,
            report: InkluseKit.RunReport(
                snapshotWrittenAt: report.snapshotWrittenAt, messagesNew: report.messagesNew,
                messagesChanged: report.messagesChanged, mediaBytesSent: report.bytesSent,
                framesRefused: report.framesRefused, mediaRefused: report.mediaRefused,
                firstLook: report.firstLook.map { look in
                    InkluseKit.FirstLook(
                        messages: look.messages, chats: look.chats, firstMessageAt: look.firstMessageAt,
                        lastMessageAt: look.lastMessageAt, attachments: look.attachments,
                        attachmentBytes: look.attachmentBytes, attachmentsMissing: look.attachmentsNotOnPhone,
                        signalBackupBytes: look.signalBackupBytes, disappearingChats: look.disappearingChats,
                        disappearingMessages: look.disappearingMessages, signalVersion: report.signalVersion,
                        archiveRoom: look.archiveRoom.map(Self.room))
                }),
            diagnostic: outcome.diagnostic)
    }

    private static func resultAndReason(_ result: InkluseMobile.RunResult, _ reason: InkluseMobile.RunReason?) -> (
        InkluseKit.RunResult, InkluseKit.RunReason?
    ) {
        switch (result, reason) {
        case (.unfinished, .cancelled?): return (.cancelled, nil)
        case (.unfinished, .budgetSpent?): return (.unfinished, nil)
        default: return (Self.result(result), reason.flatMap(Self.reason))
        }
    }

    private static func result(_ result: InkluseMobile.RunResult) -> InkluseKit.RunResult {
        switch result {
        case .ok: .ok
        case .okMediaWaiting: .okMediaWaiting
        case .waiting: .waiting
        case .unfinished: .unfinished
        case .failed: .failed
        }
    }

    /// `nil` for the two reasons the app expresses as a result.
    private static func reason(_ reason: InkluseMobile.RunReason) -> InkluseKit.RunReason? {
        switch reason {
        case .noBackup: .noBackup
        case .signalStillWriting: .signalStillWriting
        case .meteredNetwork: .meteredNetwork
        case .cancelled, .budgetSpent: nil
        case .breaker: .breaker
        case .rotatedElsewhere: .rotatedElsewhere
        case .revoked: .revoked
        case .cannotReadFolder: .cannotReadFolder
        case .cannotReadWhileLocked: .cannotReadWhileLocked
        case .wrongSignalKey: .wrongSignalKey
        case .signedOut: .signedOut
        case .vaultUnreachable: .vaultUnreachable
        case .vaultRefused: .vaultRefused
        case .sourceChanged: .sourceChanged
        case .unreadableBackup: .unreadableBackup
        case .framesLeftOut: .framesLeftOut
        case .budgetTooShort: .budgetTooShort
        case .storageFailed: .storageFailed
        case .invalidKey: .invalidKey
        case .folderAccessLost: .folderAccessLost
        case .archiveFull: .archiveFull
        }
    }

    /// The app's reason as the library takes it, for a run the app did not start.
    private static func libraryReason(_ reason: InkluseKit.RunReason) -> InkluseMobile.RunReason {
        switch reason {
        case .noBackup: .noBackup
        case .signalStillWriting: .signalStillWriting
        case .meteredNetwork: .meteredNetwork
        case .breaker: .breaker
        case .rotatedElsewhere: .rotatedElsewhere
        case .revoked: .revoked
        case .cannotReadFolder: .cannotReadFolder
        case .cannotReadWhileLocked: .cannotReadWhileLocked
        case .wrongSignalKey: .wrongSignalKey
        case .signedOut: .signedOut
        case .vaultUnreachable: .vaultUnreachable
        case .vaultRefused: .vaultRefused
        case .sourceChanged: .sourceChanged
        case .unreadableBackup: .unreadableBackup
        case .framesLeftOut: .framesLeftOut
        case .budgetTooShort: .budgetTooShort
        case .storageFailed: .storageFailed
        case .invalidKey: .invalidKey
        case .folderAccessLost: .folderAccessLost
        case .archiveFull: .archiveFull
        }
    }

    private static func room(_ room: InkluseMobile.ArchiveRoom) -> InkluseKit.ArchiveRoom {
        InkluseKit.ArchiveRoom(usedBytes: room.usedBytes, quotaBytes: room.quotaBytes)
    }

    private static func level(_ level: InkluseMobile.ClockLevel) -> InkluseKit.LocalStatus.ClockLevel {
        switch level {
        case .fresh: .fresh
        case .warning: .warning
        case .alarm: .alarm
        }
    }

    private static func sourceStale(_ stale: InkluseMobile.SourceStale) -> InkluseKit.LocalStatus.SourceStale {
        switch stale {
        case .noNewBackup: .noNewBackup
        case .importBehind: .importBehind
        }
    }

    private static func status(_ status: InkluseMobile.LocalStatus) -> InkluseKit.LocalStatus {
        let (lastResult, reason): (InkluseKit.RunResult?, InkluseKit.RunReason?) =
            status.lastResult.map { resultAndReason($0, status.reason) } ?? (nil, status.reason.flatMap(Self.reason))
        return InkluseKit.LocalStatus(
            phoneClock: status.phoneClock, sourceClock: status.sourceClock, lastResult: lastResult, reason: reason,
            waiting: .init(
                messages: status.waiting.messages, mediaBytes: status.waiting.mediaBytes,
                forSignal: status.waiting.mediaBytesForSignal > 0),
            breaker: status.breaker.map { .init(known: $0.known, changed: $0.changed) },
            notify: .init(
                sourceStaleAt: status.notify.sourceStaleAt,
                sourceStale: Self.sourceStale(status.notify.sourceStale),
                notRunningAt: status.notify.notRunningAt, needsYou: status.notify.needsYou.flatMap(Self.reason),
                needsYouAt: status.notify.needsYouAt, repeatEvery: status.notify.repeatEvery,
                setupReminderAfter: status.notify.setupReminderAfter),
            framesLeftOut: status.framesLeftOut, diagnostic: status.diagnostic,
            phoneClockLevel: status.phoneClockLevel.map(Self.level),
            sourceClockLevel: status.sourceClockLevel.map(Self.level),
            archiveFull: status.archiveFull.map {
                InkluseKit.ArchiveFull(code: $0.code, room: $0.room.map(Self.room))
            })
    }
}

/// The library's own source of a plain folder, kept as the library's object so a run hands it
/// back unchanged.
private final class LibrarySource: InkluseKit.Source {
    let source: any InkluseMobile.Source

    init(_ source: any InkluseMobile.Source) { self.source = source }

    func list(dir: String) throws -> [InkluseKit.SourceEntry] {
        try source.list(dir: dir).map { InkluseKit.SourceEntry(name: $0.name, size: $0.size, isDir: $0.isDir) }
    }

    func open(path: String) throws -> Int32 { try source.openFd(path: path) }

    /// What a run hands the library: the library's own source as it is; any other through the
    /// bridge below.
    static func library(_ source: any InkluseKit.Source) -> any InkluseMobile.Source {
        (source as? LibrarySource)?.source ?? AppSource(source)
    }
}

/// A source the app implements, as the library calls it. Only the kind of a failure crosses.
private final class AppSource: InkluseMobile.Source {
    private let source: any InkluseKit.Source

    init(_ source: any InkluseKit.Source) { self.source = source }

    func list(dir: String) throws -> [InkluseMobile.SourceEntry] {
        do {
            return try source.list(dir: dir).map {
                InkluseMobile.SourceEntry(name: $0.name, size: $0.size, isDir: $0.isDir)
            }
        } catch {
            throw Self.kind(error)
        }
    }

    func openFd(path: String) throws -> Int32 {
        do {
            return try source.open(path: path)
        } catch {
            throw Self.kind(error)
        }
    }

    private static func kind(_ error: any Error) -> InkluseMobile.SourceError {
        switch (error as NSError).code {
        case NSFileNoSuchFileError, NSFileReadNoSuchFileError, Int(ENOENT): .NotFound
        case NSFileReadNoPermissionError, Int(EACCES), Int(EPERM): .AccessDenied
        default: .Io
        }
    }
}

/// The app's sign-in as the library asks it, before every request to the vault.
private final class Tokens: InkluseMobile.TokenProvider {
    private let tokens: any InkluseKit.TokenProvider
    private let name: String

    init(_ tokens: any InkluseKit.TokenProvider, deviceName: String) {
        self.tokens = tokens
        self.name = deviceName
    }

    func token(forceRefresh: Bool) throws -> String {
        do {
            return try tokens.token(forceRefresh: forceRefresh)
        } catch let error as EngineError where error == .signedOut {
            throw InkluseMobile.MobileError.SignedOut
        } catch {
            throw InkluseMobile.MobileError.Unavailable(detail: UserMessage.of(error))
        }
    }

    func deviceName() -> String { name }
}

/// Progress as the run controller takes it: the library's eight phases in the app's four.
private final class Progress: InkluseMobile.RunListener {
    private let listener: any InkluseKit.RunListener
    #if DEBUG
        private let hold: MediaHold

        init(_ listener: any InkluseKit.RunListener, hold: MediaHold) {
            self.listener = listener
            self.hold = hold
        }
    #else
        init(_ listener: any InkluseKit.RunListener) { self.listener = listener }
    #endif

    func progress(phase: InkluseMobile.RunPhase, done: UInt64, total: UInt64, bytesSent: UInt64, bytesTotal: UInt64) {
        let shown: InkluseKit.RunPhase =
            switch phase {
            case .resume, .learn, .pick, .authenticate, .scan: .scanning
            case .text: .text
            case .media: .media
            case .close: .sealing
            }
        listener.progress(phase: shown, done: done, total: total, bytesSent: bytesSent, bytesTotal: bytesTotal)
        #if DEBUG
            if phase == .media { hold.holdOnce() }
        #endif
    }
}

/// Runs a library call and gives its errors the app's shape. The texts are the library's, which
/// name the rule that failed and never content.
private func translating<T>(_ call: () throws -> T) throws -> T {
    do {
        return try call()
    } catch let error as InkluseMobile.MobileError {
        switch error {
        case .InvalidKey(let detail), .InvalidRecoveryKey(let detail): throw EngineError.invalidKey(detail)
        case .InvalidAddress: throw EngineError.refused("Inkluse talks to its server over https only.")
        case .SignedOut: throw EngineError.signedOut
        case .Unavailable(let detail): throw EngineError.unavailable(detail)
        case .Refused(let detail): throw EngineError.refused(detail)
        case .RotatedElsewhere: throw EngineError.rotatedElsewhere
        case .Busy: throw EngineError.busy
        case .Storage(let detail): throw EngineError.failed("This phone's storage failed: \(detail).")
        case .Internal(let detail): throw EngineError.failed("Inkluse failed: \(detail).")
        }
    }
}

#if DEBUG
    /// Holds the first run that reaches its media at that point, until released or the run is
    /// cancelled, so a walk finds an import in the middle of its media for as long as it needs.
    /// Unarmed it lets everything through.
    final class MediaHold: @unchecked Sendable {
        private let condition = NSCondition()
        private var armed = false
        private var holding = false
        private var released = false

        func arm() { condition.withLock { armed = true } }

        var isArmed: Bool { condition.withLock { armed } }
        var isHolding: Bool { condition.withLock { holding } }

        func holdOnce() {
            condition.lock()
            defer { condition.unlock() }
            guard armed, !released else { return }
            holding = true
            while !released { condition.wait() }
            holding = false
        }

        func release() {
            condition.withLock {
                released = true
                condition.broadcast()
            }
        }

        /// A cancel lets the held run go on to see it.
        func wake() { release() }
    }
#endif
