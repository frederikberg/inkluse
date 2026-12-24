import Foundation
import Observation

/// The Keys screen: the read key for a computer (after device authentication), a new read key,
/// the devices and their three answers, a rotation made elsewhere, and a changed Signal recovery
/// key. Every act that signs asks for the archive key again; it is held only for the act.
@MainActor
@Observable
public final class KeysModel {
    /// The read key, shown only after the person authenticated on this device.
    public private(set) var revealedReadKey: String?
    /// How often device authentication was asked for, and how often it said yes.
    public private(set) var authenticationRequests = 0
    public private(set) var authenticationsGranted = 0
    /// The archive state behind the Devices list, `nil` until the archive key was pasted.
    public private(set) var devices: ArchiveState?
    public private(set) var busy = false
    public private(set) var message: String?
    /// What the last act achieved, in one sentence.
    public private(set) var done: String?
    /// An answer about another device that signs something, waiting for a yes.
    public private(set) var pendingAnswer: PendingAnswer?

    public struct PendingAnswer: Equatable, Sendable {
        public var device: ArchiveDevice
        public var action: OtherDeviceAction

        /// What the answer does, asked before it is signed.
        public var question: String {
            switch action {
            case .stopWatching:
                "Inkluse stops watching this device: its health no longer counts, it stays in the archive and everything it wrote stays valid. Use this when it is not used any more."
            case .revoke: DeviceText.lostConsequence
            }
        }
    }

    private let engine: any Engine
    private let secrets: any SecretStore
    private let progressStore: any ProgressStore
    private let tokens: any TokenProvider
    private let stateDir: String
    private let authenticate: @Sendable (String) async -> Bool
    private let runActive: @MainActor () -> Bool
    /// The archive key of the Devices flow, until the screen is left or the app leaves the front.
    private var devicesArchiveKey: String?

    /// `runActive` says whether a run is going on: an act that starts a new key generation would
    /// end it as rotated elsewhere, so such acts wait for it.
    public init(
        engine: any Engine, secrets: any SecretStore, progress: any ProgressStore, tokens: any TokenProvider,
        stateDir: String, authenticate: @escaping @Sendable (String) async -> Bool,
        runActive: @escaping @MainActor () -> Bool = { false }
    ) {
        self.engine = engine
        self.secrets = secrets
        self.progressStore = progress
        self.tokens = tokens
        self.stateDir = stateDir
        self.authenticate = authenticate
        self.runActive = runActive
    }

    /// Acts that start a new key generation (New read key, Lost or stolen) are offered only while
    /// no run is going on.
    public var offersNewGeneration: Bool { !runActive() }

    /// Why an act that starts a new key generation is not offered.
    public static let waitForRun = "An import is running. This is offered again once it has finished."

    private var progress: SetupProgress { progressStore.load() ?? SetupProgress() }

    // MARK: Read key for your computer

    public func revealReadKey() async {
        authenticationRequests += 1
        guard await authenticate("Show the read key for your computer") else {
            message = "The read key is shown only after Face ID or the passcode."
            return
        }
        authenticationsGranted += 1
        message = nil
        revealedReadKey = secrets.readString(.readKey)
    }

    public func hideReadKey() { revealedReadKey = nil }

    /// Leaving the screen forgets what it showed and any archive key it held.
    public func leave() {
        appLeftFront()
        message = nil
        done = nil
    }

    /// The app left the front (another app, the app switcher, a locked phone): the read key on
    /// screen and the archive key of the Devices list are forgotten.
    public func appLeftFront() {
        revealedReadKey = nil
        devicesArchiveKey = nil
        devices = nil
        pendingAnswer = nil
    }

    // MARK: Acts that need the archive key

    /// New read key: a new generation. The old key keeps reading what was written before.
    @discardableResult
    public func newReadKey(archiveKey: String) async -> Bool {
        guard offersNewGeneration else {
            message = Self.waitForRun
            return false
        }
        return await withArchiveKey(archiveKey) { engine, vault, key, stateDir, tokens in
            try engine.rotate(vaultURL: vault, archiveKey: key, stateDir: stateDir, tokens: tokens)
        } then: { readKey in
            self.revealedReadKey = nil
            guard self.store(readKey: readKey) else { return nil }
            return
                "A new read key is in place. Copy it to your computer; the old one reads nothing written from now on."
        }
    }

    /// Another device changed the archive's key: a read key for the generation it started.
    @discardableResult
    public func archiveWasRotated(archiveKey: String) async -> Bool {
        await withArchiveKey(archiveKey) { engine, vault, key, stateDir, tokens in
            try engine.issueReadKey(vaultURL: vault, archiveKey: key, stateDir: stateDir, tokens: tokens)
        } then: { readKey in
            guard self.store(readKey: readKey) else { return nil }
            return "This phone has the archive's current key. Tap Continue import."
        }
    }

    /// Devices: the list, read with the archive key.
    @discardableResult
    public func loadDevices(archiveKey: String) async -> Bool {
        let accepted = await withArchiveKey(archiveKey) { engine, vault, key, _, tokens in
            try engine.look(vaultURL: vault, archiveKey: key, tokens: tokens)
        } then: { state in
            self.devices = state
            return nil
        }
        if accepted { devicesArchiveKey = archiveKey.trimmingCharacters(in: .whitespacesAndNewlines) }
        return accepted
    }

    /// One of the two answers that sign something about another device: asked first.
    public func propose(device: ArchiveDevice, action: OtherDeviceAction) {
        guard devicesArchiveKey != nil else { return }
        if action == .revoke, !offersNewGeneration {
            message = Self.waitForRun
            return
        }
        pendingAnswer = PendingAnswer(device: device, action: action)
    }

    public func cancelAnswer() { pendingAnswer = nil }

    /// Signs the answer the person said yes to. Only `propose` makes one, so nothing is signed
    /// that was not asked first.
    public func confirmAnswer(_ pending: PendingAnswer) async {
        pendingAnswer = nil
        if pending.action == .revoke, !offersNewGeneration {
            message = Self.waitForRun
            return
        }
        await answer(device: pending.device.id, action: pending.action)
    }

    private func answer(device: String, action: OtherDeviceAction) async {
        guard let key = devicesArchiveKey, let vault = progress.vaultURL else { return }
        busy = true
        defer { busy = false }
        let engine = self.engine
        let tokens = self.tokens
        let stateDir = self.stateDir
        do {
            devices = try await offMain {
                try engine.retire(
                    vaultURL: vault, archiveKey: key, stateDir: stateDir, device: device, action: action, tokens: tokens
                )
            }
            done =
                action == .revoke
                ? "The device is revoked and the archive has a new key generation. Copy the new read key to your computer."
                : "The device is no longer watched. Everything it wrote stays."
            if action == .revoke, let devices {
                // A revocation starts a new generation; this phone follows it.
                let readKey = try await offMain {
                    try engine.issueReadKey(vaultURL: vault, archiveKey: key, stateDir: stateDir, tokens: tokens)
                }
                guard store(readKey: readKey) else {
                    done = nil
                    return
                }
                var updated = progress
                updated.enrolled?.generation = devices.generation
                progressStore.save(updated)
            }
        } catch {
            message = UserMessage.of(error)
        }
    }

    /// The person changed Signal's recovery key.
    @discardableResult
    public func recoveryKeyChanged(_ text: String) -> Bool {
        do {
            let key = try engine.signalBackupKey(recoveryKey: text)
            guard secrets.write(key, for: .signalBackupKey) else {
                message = "Signal's backup key could not be stored on this phone. Paste the recovery key again."
                return false
            }
            message = nil
            done = "Signal's new recovery key is stored. The next import checks it."
            return true
        } catch {
            message = UserMessage.of(error)
            return false
        }
    }

    /// Checks that a pasted archive key is this archive's, then runs `act` off the main actor.
    private func withArchiveKey<T: Sendable>(
        _ text: String,
        act: @escaping @Sendable (any Engine, String, String, String, any TokenProvider) throws -> T,
        then: (T) -> String?
    ) async -> Bool {
        let key = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let vault = progress.vaultURL, let anchor = progress.enrolled?.anchor else { return false }
        busy = true
        defer { busy = false }
        let engine = self.engine
        let tokens = self.tokens
        let stateDir = self.stateDir
        do {
            // Seconds with the library: the anchor derives from the owner's signing key.
            guard try await offMain({ try engine.parseArchiveKey(key).anchor }) == anchor else {
                message = "This key belongs to another archive."
                return false
            }
        } catch {
            message = UserMessage.of(error)
            return false
        }
        do {
            let result = try await offMain { try act(engine, vault, key, stateDir, tokens) }
            message = nil
            done = then(result)
            return message == nil
        } catch {
            message = UserMessage.of(error)
            return false
        }
    }

    /// Stores a new read key; when that fails, the message says how to get it again.
    private func store(readKey: String) -> Bool {
        guard secrets.writeString(readKey, for: .readKey) else {
            message =
                "The archive's new read key could not be stored on this phone. Paste the archive key under Another device changed the archive's key to fetch it again."
            return false
        }
        return true
    }
}
