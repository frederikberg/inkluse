import Foundation
import Observation

/// Owns the one run that may be active: a check, the first import, a continued import, or the
/// nightly one. Every trigger goes through here, so a tap, the continued-processing task and the
/// nightly task can never start two runs at once.
@MainActor
@Observable
public final class RunController {
    public enum Trigger: String, Sendable, Equatable {
        /// A tap on Start import or Continue import.
        case foreground
        case nightly
    }

    public struct Progress: Equatable, Sendable {
        public var phase: RunPhase
        public var done: UInt64
        public var total: UInt64
        public var bytesSent: UInt64
        public var bytesTotal: UInt64
        /// What the media still to send takes at the speed measured since the media began, once
        /// they have run for `RunController.rateAfter`.
        public var secondsLeft: Double? = nil

        /// 0 to 1, by bytes once there are any to send, by steps before.
        public var fraction: Double {
            if bytesTotal > 0 { return min(1, Double(bytesSent) / Double(bytesTotal)) }
            return total > 0 ? min(1, Double(done) / Double(total)) : 0
        }
    }

    public enum Activity: Equatable, Sendable {
        case idle
        case checking
        case importing(Trigger, Progress?)
    }

    public private(set) var activity: Activity = .idle
    public private(set) var status: LocalStatus = .empty
    public private(set) var lastOutcome: RunOutcome?
    /// The import in progress was stopped because the network turned metered and goes on without
    /// media; counts such restarts since launch.
    public private(set) var restartsForNetwork = 0
    /// When the active run was asked to stop, for measuring how long it took.
    public private(set) var cancelRequestedAt: Date?
    public private(set) var lastCancelSeconds: Double?

    /// Called on the main actor after every run, with its outcome: notifications, the nightly
    /// task, the continued-processing task all follow from here.
    public var onRunEnded: (@MainActor (RunOutcome, Trigger?) -> Void)?
    /// Called on the main actor at an import's first progress. The library has written by then
    /// that an import is under way, so the status read now is what a process ended mid-run leaves:
    /// the notifications and the nightly task planned from it hold even if the app never sees the
    /// run end.
    public var onImportStarted: (@MainActor (Trigger) -> Void)?

    public var isImporting: Bool {
        if case .importing = activity { return true }
        return false
    }

    private let engine: any Engine
    private let secrets: any SecretStore
    private let progressStore: any ProgressStore
    private let tokens: any TokenProvider
    private let stateDir: String
    private let software: String
    private let sourceRoot: @MainActor () -> String
    private let networkIsMetered: @MainActor () -> Bool
    private let now: @Sendable () -> Date
    private var importer: (any Importer)?
    private var endWaiters: [CheckedContinuation<RunOutcome?, Never>] = []
    /// What the import in progress was started with, and whether it is to start again without
    /// media once it has stopped.
    private var activeMode: RunMode?
    private var restartWithoutMedia = false
    /// When the media of the active run began to go up, and what had gone up then.
    private var mediaSince: (at: Date, bytes: UInt64)?

    /// How long the media run before a time left is said.
    public static let rateAfter: TimeInterval = 60

    public init(
        engine: any Engine, secrets: any SecretStore, progress: any ProgressStore, tokens: any TokenProvider,
        stateDir: String, software: String, sourceRoot: @escaping @MainActor () -> String,
        networkIsMetered: @escaping @MainActor () -> Bool, now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.engine = engine
        self.secrets = secrets
        self.progressStore = progress
        self.tokens = tokens
        self.stateDir = stateDir
        self.software = software
        self.sourceRoot = sourceRoot
        self.networkIsMetered = networkIsMetered
        self.now = now
    }

    /// What Share diagnostic shares: the library's newest, kept across app starts, or that of a
    /// run that failed before the library could keep one.
    public var diagnostic: String? {
        status.diagnostic ?? lastOutcome.flatMap { $0.result == .failed ? $0.diagnostic : nil }
    }

    private func ensureImporter() throws -> any Importer {
        if let importer { return importer }
        let made = try engine.importer(stateDir: stateDir, software: software)
        importer = made
        return made
    }

    private var keys: RunKeys? {
        guard let readKey = secrets.readString(.readKey),
            let device = secrets.readJSON(StoredDeviceKey.self, .deviceKey),
            let signal = secrets.read(.signalBackupKey)
        else { return nil }
        return RunKeys(readKey: readKey, deviceSecret: device.secret, signalBackupKey: signal)
    }

    /// The status from the state directory: no key, no network.
    public func refreshStatus() {
        guard let importer = try? ensureImporter() else { return }
        if let status = try? importer.status(now: now()) { self.status = status }
    }

    /// A check: reads Signal's folder, uploads nothing. `nil` when another run is active or the
    /// keys are not there yet.
    public func check() async -> RunOutcome? {
        guard activity == .idle, let keys else { return nil }
        activity = .checking
        let outcome = await perform(keys: keys, mode: .check, trigger: nil)
        return outcome
    }

    /// Starts an import unless a run is active. Returns whether it started. A phone set up whose
    /// keychain no longer holds one of the run's keys starts none and has the library remember
    /// why, so the status says it and it notifies.
    @discardableResult
    public func startImport(trigger: Trigger, pastBreaker: Bool = false) -> Bool {
        guard activity == .idle else { return false }
        guard let keys else {
            rememberMissingKey(trigger: trigger)
            return false
        }
        let mode = SchedulePolicy.importMode(
            trigger: trigger, progress: currentProgress, pastBreaker: pastBreaker,
            networkIsMetered: networkIsMetered())
        activity = .importing(trigger, nil)
        Task { await self.perform(keys: keys, mode: mode, trigger: trigger) }
        return true
    }

    /// The run's keys the keychain says it does not hold. One it could not read (a locked phone, a
    /// busy keychain) is a moment and is not counted.
    private var missingKeys: [String] {
        let names: [(SecretItem, String)] = [
            (.readKey, "read key"), (.deviceKey, "device key"), (.signalBackupKey, "Signal backup key"),
        ]
        return names.filter { secrets.fetch($0.0) == .notFound }.map(\.1)
    }

    private func rememberMissingKey(trigger: Trigger) {
        let missing = missingKeys
        guard currentProgress.isComplete, !missing.isEmpty, let importer = try? ensureImporter() else { return }
        let detail = "no \(missing.joined(separator: ", no ")) in the keychain"
        guard (try? importer.rememberFailure(reason: .invalidKey, detail: detail)) != nil else { return }
        let outcome = RunOutcome(
            result: .failed, reason: .invalidKey, report: RunReport(),
            diagnostic: "Inkluse diagnostic\nstep: start\nerror: \(detail)")
        lastOutcome = outcome
        refreshStatus()
        onRunEnded?(outcome, trigger)
    }

    /// Forgets what the runs kept for this phone's device (its writer and outbox, the index, the
    /// run state) but the device-list memory: for a device that was revoked and is set up again
    /// under a new device key. Only with no run active; returns whether it went.
    @discardableResult
    public func discardState() -> Bool {
        guard activity == .idle, let importer = try? ensureImporter() else { return false }
        do {
            try importer.forgetDevice()
        } catch {
            return false
        }
        lastOutcome = nil
        status = .empty
        refreshStatus()
        return true
    }

    /// Asks the active run to stop. It closes with a checkpoint and returns `.cancelled`.
    public func cancel() {
        guard activity != .idle else { return }
        cancelRequestedAt = now()
        restartWithoutMedia = false
        importer?.cancel()
    }

    /// The system ended the time it granted the active run: as `cancel`, but runs ended so before
    /// they get further count toward `.budgetTooShort`.
    public func expire() {
        guard activity != .idle else { return }
        cancelRequestedAt = now()
        restartWithoutMedia = false
        importer?.expire()
    }

    /// The network or the person's mobile-data choice changed: an import sending media that may
    /// no longer is stopped and starts again without media, under the same trigger.
    public func networkChanged() {
        guard case .importing(true, _, _, _)? = activeMode, isImporting,
            !SchedulePolicy.mediaAllowed(networkIsMetered: networkIsMetered(), progress: currentProgress)
        else { return }
        restartWithoutMedia = true
        importer?.cancel()
    }

    private var currentProgress: SetupProgress { progressStore.load() ?? SetupProgress() }

    /// Waits until no run is active; returns the outcome of the run that was, if any.
    public func waitUntilIdle() async -> RunOutcome? {
        if activity == .idle { return nil }
        return await withCheckedContinuation { endWaiters.append($0) }
    }

    private func perform(keys: RunKeys, mode: RunMode, trigger: Trigger?) async -> RunOutcome? {
        var mode = mode
        var outcome: RunOutcome
        repeat {
            activeMode = mode
            restartWithoutMedia = false
            outcome = await runOnce(keys: keys, mode: mode)
            guard restartWithoutMedia, outcome.result == .cancelled,
                case .importing(_, let budget, let pastBreaker, let skip) = mode
            else { break }
            restartsForNetwork += 1
            mode = .importing(meteredOK: false, budgetSeconds: budget, pastBreaker: pastBreaker, skipDisappearing: skip)
        } while true
        activeMode = nil
        restartWithoutMedia = false
        mediaSince = nil
        if let requested = cancelRequestedAt {
            lastCancelSeconds = now().timeIntervalSince(requested)
            cancelRequestedAt = nil
        }
        lastOutcome = outcome
        activity = .idle
        refreshStatus()
        onRunEnded?(outcome, trigger)
        let waiters = endWaiters
        endWaiters = []
        for waiter in waiters { waiter.resume(returning: outcome) }
        return outcome
    }

    /// One run of the library. A run it refuses with an error is a failed run whose reason says
    /// what the error was and whose diagnostic is the error's text, which names a rule and never
    /// content.
    private func runOnce(keys: RunKeys, mode: RunMode) async -> RunOutcome {
        let engine = self.engine
        let tokens = self.tokens
        let root = sourceRoot()
        let listener = Listener { [weak self] progress in
            Task { @MainActor in self?.apply(progress) }
        }
        do {
            let importer = try ensureImporter()
            return try await offMain {
                try importer.run(
                    keys: keys, source: engine.pathSource(root: root), tokens: tokens, listener: listener, mode: mode)
            }
        } catch {
            let engineError = error as? EngineError
            return RunOutcome(
                result: .failed, reason: RunReason.of(engineError), report: RunReport(),
                diagnostic: "Inkluse diagnostic\nstep: run\nerror: \(UserMessage.of(error))")
        }
    }

    private func apply(_ progress: Progress) {
        guard case .importing(let trigger, let before) = activity else { return }
        var progress = progress
        progress.secondsLeft = secondsLeft(progress)
        activity = .importing(trigger, progress)
        if before == nil {
            refreshStatus()
            onImportStarted?(trigger)
        }
    }

    /// The time left of the media, from the bytes sent over the time since they began.
    private func secondsLeft(_ progress: Progress) -> Double? {
        guard progress.phase == .media, progress.bytesTotal > 0 else {
            mediaSince = nil
            return nil
        }
        let now = now()
        guard let since = mediaSince, progress.bytesSent >= since.bytes else {
            mediaSince = (now, progress.bytesSent)
            return nil
        }
        let elapsed = now.timeIntervalSince(since.at)
        let sent = Double(progress.bytesSent - since.bytes)
        guard elapsed >= Self.rateAfter, sent > 0 else { return nil }
        return Double(progress.bytesTotal - min(progress.bytesTotal, progress.bytesSent)) / (sent / elapsed)
    }

    private final class Listener: RunListener, @unchecked Sendable {
        let forward: @Sendable (Progress) -> Void
        init(forward: @escaping @Sendable (Progress) -> Void) { self.forward = forward }
        func progress(phase: RunPhase, done: UInt64, total: UInt64, bytesSent: UInt64, bytesTotal: UInt64) {
            forward(Progress(phase: phase, done: done, total: total, bytesSent: bytesSent, bytesTotal: bytesTotal))
        }
    }
}

extension RunReason {
    /// The reason of a run the library refused with an error before it could say one itself.
    static func of(_ error: EngineError?) -> RunReason {
        switch error {
        case .signedOut?: .signedOut
        case .invalidKey?: .invalidKey
        case .unavailable?: .vaultUnreachable
        case .refused?: .vaultRefused
        case .rotatedElsewhere?: .rotatedElsewhere
        case .busy?, .failed?, nil: .storageFailed
        }
    }
}

/// When runs happen and how, as policy the background tasks and the screens read.
public enum SchedulePolicy {
    /// The nightly `BGProcessingTask`.
    public static let nightlyIdentifier = "com.frederikberg.inkluse.nightly"
    /// Continued-processing requests are named under this prefix; the Info.plist permits it as
    /// `com.frederikberg.inkluse.import.*`.
    public static let continuedIdentifierPrefix = "com.frederikberg.inkluse.import."

    /// The first chance for the nightly run: the next 02:00 at least an hour away. Signal writes
    /// its own backup at night, and the system picks the moment from there on (power, network).
    public static func nightlyEarliestBegin(after now: Date, calendar: Calendar) -> Date {
        var components = calendar.dateComponents([.year, .month, .day], from: now)
        components.hour = 2
        components.minute = 0
        var candidate = calendar.date(from: components) ?? now
        while candidate.timeIntervalSince(now) < 3_600 {
            candidate = calendar.date(byAdding: .day, value: 1, to: candidate) ?? candidate.addingTimeInterval(86_400)
        }
        return candidate
    }

    /// The budget every run gets: none. The nightly run is a processing task, whose length iOS
    /// grants as it sees fit and never states; its expiration cancels the run, which closes with a
    /// mark and continues next time. A budget would take the library's seal reserve off a length
    /// nobody knows, and the refresh slot of about 30 seconds that a budget could name is shorter
    /// than that reserve, so no refresh task is used.
    public static let budgetSeconds: UInt32? = nil

    /// The library uploads media only when told the network allows it, so "on mobile data too"
    /// matters only while the network is metered.
    public static func importMode(
        trigger: RunController.Trigger, progress: SetupProgress, pastBreaker: Bool, networkIsMetered: Bool
    ) -> RunMode {
        .importing(
            meteredOK: mediaAllowed(networkIsMetered: networkIsMetered, progress: progress),
            budgetSeconds: budgetSeconds, pastBreaker: pastBreaker, skipDisappearing: progress.skipDisappearing)
    }

    public static func mediaAllowed(networkIsMetered: Bool, progress: SetupProgress) -> Bool {
        !networkIsMetered || progress.mediaOnMobileData
    }

    /// The screen stays on exactly while an import runs and its screen is in front.
    public static func keepsScreenOn(importing: Bool, screenVisible: Bool, appActive: Bool) -> Bool {
        importing && screenVisible && appActive
    }

    /// Copies of a key are local to this phone (no Handoff) and leave the clipboard after this.
    public static let pasteboardLifetime: TimeInterval = 120
}
