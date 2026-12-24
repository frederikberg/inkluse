import Foundation
import Observation

/// What setup needs from the app around it.
public struct SetupEnvironment: Sendable {
    public var engine: any Engine
    public var secrets: any SecretStore
    public var progress: any ProgressStore
    public var tokens: any TokenProvider
    public var tokenHolder: OidcTokenHolder
    public var stateDir: String
    /// Opens the sign-in for a vault; `nil` when the person closed it.
    public var signIn: @Sendable (URL) async throws -> SignInResult?
    /// Whether the clipboard still holds the copy this app made of a key: a paste-back from it
    /// proves nothing about the password manager.
    public var ownCopyOnClipboard: @MainActor @Sendable () -> Bool

    public init(
        engine: any Engine, secrets: any SecretStore, progress: any ProgressStore, tokens: any TokenProvider,
        tokenHolder: OidcTokenHolder, stateDir: String, signIn: @escaping @Sendable (URL) async throws -> SignInResult?,
        ownCopyOnClipboard: @escaping @MainActor @Sendable () -> Bool = { false }
    ) {
        self.engine = engine
        self.secrets = secrets
        self.progress = progress
        self.tokens = tokens
        self.tokenHolder = tokenHolder
        self.stateDir = stateDir
        self.signIn = signIn
        self.ownCopyOnClipboard = ownCopyOnClipboard
    }
}

/// Setup on the phone as a sequence of steps, each of which can be repeated. The step reached is
/// recomputed from what is stored whenever the model starts, so ending the app at any point
/// continues at that step with the same keys.
///
/// Order is what makes a repeat harmless: the device key is stored before anything is signed; the
/// archive key sits in the interim item from its creation (or paste) until the read key is stored;
/// enrolling a device the list already holds changes nothing.
@MainActor
@Observable
public final class SetupModel {
    public enum Step: Equatable, Sendable {
        case server
        case archive
        case signal
        /// Setup is through; the import and status screen leads.
        case home
    }

    public enum ArchivePhase: Equatable, Sendable {
        case loading
        /// What the sign-in belongs to: nothing, or archives whose key the person pastes.
        case choose(found: [ArchiveSummary])
        /// Looking for the sign-in's archives failed (no network, a proxy): neither "none" nor a
        /// way to create one, only Try again.
        case lookupFailed
        /// One exists and the person asked for another: the second confirmation.
        case confirmAnother(existing: ArchiveSummary)
        /// A new archive key, shown with Copy, waiting for it to be pasted back.
        case newKey(String)
        case pasteKey(expectedAnchor: String?)
        /// Before signing: what the archive holds, and a question per other device.
        case devices(ArchiveState)
    }

    public enum DeviceAnswer: String, Sendable, Equatable, CaseIterable {
        case stillInUse
        case notInUse
        case lost
    }

    /// A step of setup the person completed.
    public enum StepDone: String, Sendable, Equatable {
        case signIn
        case archive
        /// Signal writes into the folder Inkluse reads: the first check found a backup or one being
        /// written.
        case signalFolder
        case recoveryKey
        case startImport
        /// "Set up this phone again": setup begins anew at the archive step.
        case startOver
    }

    public private(set) var step: Step = .server
    public private(set) var archivePhase: ArchivePhase = .loading
    public private(set) var progress: SetupProgress
    public var answers: [String: DeviceAnswer] = [:]
    public private(set) var busy = false
    /// The one sentence that says what went wrong, `nil` when nothing did.
    public private(set) var message: String?
    public var addressText = ""
    /// What was stored says this is not a setup in progress, but the process was not started by a
    /// person in front of the app, so nothing was erased yet: the next `resume(mayErase: true)`
    /// puts it right.
    public private(set) var putRightLater = false
    /// The person said yes to "Set up this phone again", after its question.
    public private(set) var startOverConfirmed = false
    /// The server's invite code, typed where a new archive is created; sent only then.
    public var inviteCode = ""
    /// Called after each completed step: the setup reminder is planned anew from it, and the
    /// notification permission is asked for at sign-in.
    @ObservationIgnored public var onStepDone: (@MainActor (StepDone) -> Void)?

    /// What "Set up this phone again" asks before it acts.
    public static let startOverQuestion =
        "This phone gets a new device key and is added to the archive again: you paste the archive key from your password manager, then Inkluse imports Signal's backup again. What it had not yet uploaded is discarded; the sign-in and Signal's recovery key stay."

    private let env: SetupEnvironment

    public init(environment: SetupEnvironment) {
        env = environment
        progress = environment.progress.load() ?? SetupProgress()
        addressText = progress.vaultURL.map { URL(string: $0)?.host ?? $0 } ?? ""
    }

    public var vaultURL: String? { progress.vaultURL }

    /// A new archive key is on screen, waiting to be saved and pasted back.
    public var showsArchiveKey: Bool {
        guard step == .archive, case .newKey = archivePhase else { return false }
        return true
    }

    /// This device's id once its key exists.
    public var deviceId: String? { env.secrets.readJSON(StoredDeviceKey.self, .deviceKey)?.id }

    /// Compares what is stored, puts right what is not a setup in progress, and finds the step.
    /// `mayErase` is false in a process the system started without a person in front of the app
    /// (a background task): a store that answers wrongly then must not cost the phone its keys.
    public func resume(mayErase: Bool = true) async {
        message = nil
        reconcile(mayErase: mayErase)
        guard progress.vaultURL != nil, env.secrets.read(.signIn) != nil else {
            step = .server
            return
        }
        if progress.enrolled == nil {
            step = .archive
            await resumeArchive()
            return
        }
        step = progress.firstImportStarted ? .home : .signal
    }

    /// Keys and state: normal. A device key without state (the app was deleted and installed
    /// again): its id is remembered, the old items are wiped, setup starts over. State without
    /// keys (a transferred phone): the state is wiped, setup starts over.
    ///
    /// Only an answer of "not there" counts as missing. A read the store refused, or a file that
    /// is there and does not read, changes nothing: it is a moment, not a transferred phone.
    private func reconcile(mayErase: Bool) {
        let stored = env.progress.fetch()
        let deviceKey = env.secrets.fetchJSON(StoredDeviceKey.self, .deviceKey)
        putRightLater = false
        switch (stored, deviceKey) {
        case (.notFound, .found(let key)):
            guard mayErase else {
                putRightLater = true
                return
            }
            env.tokenHolder.tokens = nil
            guard env.secrets.wipeAll() else {
                message = "Inkluse could not clear the keys an earlier install left on this phone. Open it again."
                return
            }
            var fresh = SetupProgress()
            fresh.previousDeviceId = key.id
            save(fresh)
        case (.found(let progress), .notFound) where progress.choice != nil || progress.enrolled != nil:
            guard mayErase else {
                self.progress = progress
                putRightLater = true
                return
            }
            env.tokenHolder.tokens = nil
            guard env.secrets.wipeAll() else {
                self.progress = progress
                return
            }
            save(SetupProgress())
        case (.found(let progress), _):
            self.progress = progress
            // Enrolment stores the read key and the step, then erases the archive key; an app ended
            // between the last two leaves the archive key behind, and an enrolled phone holds none.
            if progress.enrolled != nil { env.secrets.write(nil, for: .interimArchiveKey) }
        case (.unreadable, _):
            message = "Inkluse could not read its setup on this phone just now. Close it and open it again."
        case (.notFound, _):
            progress = SetupProgress()
        }
    }

    private func resumeArchive() async {
        if progress.keyConfirmed, env.secrets.readString(.interimArchiveKey) != nil {
            await lookBeforeSigning()
            return
        }
        switch progress.choice {
        case nil:
            await loadArchives()
        case .create:
            if let key = ensureNewArchiveKey() {
                archivePhase = .newKey(key)
            } else {
                await loadArchives()
            }
        case .existing:
            archivePhase = .pasteKey(expectedAnchor: progress.expectedAnchor)
        }
    }

    // MARK: 1. Sign in

    public func signIn() async {
        guard let url = VaultAddress.normalize(addressText) else {
            message =
                VaultAddress.isPlainHTTP(addressText)
                ? "The address has to start with https://."
                : "Type the server's address, such as inkluse.example.org."
            return
        }
        busy = true
        defer { busy = false }
        message = nil
        do {
            guard let signedIn = try await env.signIn(url) else { return }
            guard env.secrets.writeJSON(signedIn.tokens, for: .signIn) else {
                message = "The sign-in could not be stored on this phone."
                return
            }
            env.tokenHolder.tokens = signedIn.tokens
            progress.vaultURL = url.absoluteString
            progress.signedInAt = signedIn.signedInAt
            progress.signInDays = signedIn.signInDays
            progress.lastStepAt = signedIn.signedInAt
            save(progress)
            onStepDone?(.signIn)
            await resume()
        } catch {
            message = UserMessage.of(error)
        }
    }

    // MARK: 2. Which archive

    private func loadArchives() async {
        archivePhase = .loading
        guard let vault = progress.vaultURL else { return }
        let engine = env.engine
        let tokens = env.tokens
        do {
            let found = try await offMain { try engine.myArchives(vaultURL: vault, tokens: tokens) }
            archivePhase = .choose(
                found: found.sorted { ($0.createdAt ?? .distantPast) > ($1.createdAt ?? .distantPast) })
        } catch {
            message = UserMessage.of(error)
            archivePhase = .lookupFailed
            if case EngineError.signedOut = error { await signedOut() }
        }
    }

    /// Try again, after looking for the sign-in's archives failed.
    public func retryLoadingArchives() async {
        message = nil
        await loadArchives()
    }

    /// "Create a new archive". When one already exists this asks once more first.
    public func chooseCreate() async {
        if case .choose(let found) = archivePhase, let existing = found.first {
            archivePhase = .confirmAnother(existing: existing)
            return
        }
        await createArchive()
    }

    public func confirmCreateAnother() async { await createArchive() }

    public func cancelCreateAnother() async { await loadArchives() }

    /// "I have an archive key", or "Paste its archive key" for an archive found.
    public func chooseExisting(anchor: String?) async {
        guard await makeDeviceKey() else { return }
        progress.choice = .existing
        progress.expectedAnchor = anchor
        save(progress)
        archivePhase = .pasteKey(expectedAnchor: anchor)
        message = nil
    }

    /// Back from a key screen to the choice. A new key shown on screen stays until an archive
    /// exists, so a later Create shows the same key the person may have saved already; Back from
    /// the screen that takes an existing archive's key drops whatever is held.
    public func backToChoice() async {
        if progress.choice != .create {
            guard env.secrets.write(nil, for: .interimArchiveKey) else {
                message = "The archive key could not be removed from this phone. Try Back again."
                return
            }
        }
        progress.choice = nil
        progress.expectedAnchor = nil
        progress.keyConfirmed = false
        save(progress)
        message = nil
        await loadArchives()
    }

    private func createArchive() async {
        guard await makeDeviceKey() else { return }
        message = nil
        guard let key = ensureNewArchiveKey() else { return }
        progress.choice = .create
        progress.expectedAnchor = nil
        save(progress)
        archivePhase = .newKey(key)
    }

    /// The device key, made before anything else of the archive step, with the screen busy while
    /// the library makes it.
    private func makeDeviceKey() async -> Bool {
        busy = true
        defer { busy = false }
        return await ensureDeviceKey()
    }

    // MARK: 3. The device key first

    /// Seconds with the library (two hash-based key generations), so it runs off the main actor.
    /// `false` when the key could not be made or stored; the message says so.
    private func ensureDeviceKey() async -> Bool {
        guard env.secrets.read(.deviceKey) == nil else { return true }
        let engine = env.engine
        do {
            let keys = try await offMain { try engine.newDevice() }
            guard
                env.secrets.writeJSON(StoredDeviceKey(secret: keys.deviceSecret, id: keys.deviceId), for: .deviceKey)
            else {
                message = "This phone's device key could not be stored."
                return false
            }
            return true
        } catch {
            message = UserMessage.of(error)
            return false
        }
    }

    // MARK: 4. The archive key

    /// The same key however often the app is ended and opened again; `nil` when none could be
    /// made or stored, with the message saying so.
    private func ensureNewArchiveKey() -> String? {
        if let key = env.secrets.readString(.interimArchiveKey) { return key }
        do {
            let key = try env.engine.newArchiveKey()
            guard env.secrets.writeString(key, for: .interimArchiveKey) else {
                message = "The archive key could not be stored on this phone."
                return nil
            }
            return key
        } catch {
            message = UserMessage.of(error)
            return nil
        }
    }

    /// The paste-back of a new key. Only a paste equal to the key lets setup continue. Returns
    /// whether it was accepted, so the caller can clear the clipboard.
    @discardableResult
    public func pasteBack(_ text: String) async -> Bool {
        guard case .newKey(let key) = archivePhase else { return false }
        guard !env.ownCopyOnClipboard() else {
            message = Self.ownCopyRefusal
            return false
        }
        guard env.engine.sameArchiveKey(key, text) else {
            message =
                "That is not the key shown above. Copy it again, save it in your password manager, then paste it from there."
            return false
        }
        progress.keyConfirmed = true
        save(progress)
        message = nil
        await lookBeforeSigning()
        return true
    }

    /// The paste-back's refusal of the copy this screen made.
    public static let ownCopyRefusal =
        "That is still the copy made on this screen. Save the key in your password manager, then copy it from there and paste it here."

    /// The key of an existing archive. Its archive must be the one found for this sign-in.
    @discardableResult
    public func pasteExistingKey(_ text: String) async -> Bool {
        guard case .pasteKey(let expected) = archivePhase else { return false }
        let key = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let engine = env.engine
        let info: ArchiveKeyInfo
        busy = true
        defer { busy = false }
        do {
            // Seconds with the library: the anchor derives from the owner's signing key.
            info = try await offMain { try engine.parseArchiveKey(key) }
        } catch {
            message = UserMessage.of(error)
            return false
        }
        if let expected, info.anchor != expected {
            message = "This key belongs to another archive."
            return false
        }
        guard await makeDeviceKey() else { return false }
        guard env.secrets.writeString(key, for: .interimArchiveKey) else {
            message = "The archive key could not be held on this phone for setup. Paste it again."
            return false
        }
        progress.keyConfirmed = true
        save(progress)
        message = nil
        await lookBeforeSigning()
        return true
    }

    // MARK: 5. Enrol

    private func lookBeforeSigning() async {
        guard let vault = progress.vaultURL, let key = env.secrets.readString(.interimArchiveKey) else { return }
        archivePhase = .loading
        busy = true
        defer { busy = false }
        let engine = env.engine
        let tokens = env.tokens
        do {
            let state = try await offMain { try engine.look(vaultURL: vault, archiveKey: key, tokens: tokens) }
            if let previous = progress.previousDeviceId { answers[previous] = .notInUse }
            archivePhase = .devices(state)
        } catch {
            message = UserMessage.of(error)
            archivePhase =
                progress.choice == .create ? .newKey(key) : .pasteKey(expectedAnchor: progress.expectedAnchor)
            progress.keyConfirmed = false
            save(progress)
            if case EngineError.signedOut = error { await signedOut() }
        }
    }

    /// The devices of the archive other than this one, which need an answer before signing. A
    /// device this phone used before it was reinstalled is answered already and not asked.
    public func otherDevices(in state: ArchiveState) -> [ArchiveDevice] {
        state.devices.filter { $0.id != deviceId && $0.id != progress.previousDeviceId && $0.watched }
    }

    /// What the review before signing leads with: the other devices it asks about, or that the
    /// archive is new.
    public func reviewHeadline(_ state: ArchiveState) -> String {
        guard state.exists else { return "A new archive will be created." }
        switch otherDevices(in: state).count {
        case 0: return "This archive has no other device in use"
        case 1: return "This archive has 1 other device"
        case let count: return "This archive has \(count) other devices"
        }
    }

    public func canEnrol(_ state: ArchiveState) -> Bool {
        otherDevices(in: state).allSatisfy { answers[$0.id] != nil }
    }

    public func enrol() async {
        guard case .devices(let state) = archivePhase, canEnrol(state),
            let vault = progress.vaultURL, let key = env.secrets.readString(.interimArchiveKey),
            let device = env.secrets.readJSON(StoredDeviceKey.self, .deviceKey)
        else { return }
        var others: [OtherDevice] = otherDevices(in: state).compactMap { device in
            switch answers[device.id] {
            case .notInUse: OtherDevice(device: device.id, action: .stopWatching)
            case .lost: OtherDevice(device: device.id, action: .revoke)
            case .stillInUse, nil: nil
            }
        }
        if let previous = progress.previousDeviceId, state.devices.contains(where: { $0.id == previous && $0.watched })
        {
            others.append(OtherDevice(device: previous, action: .stopWatching))
        }
        let invite = inviteCode.trimmingCharacters(in: .whitespacesAndNewlines)
        let request = EnrolRequest(
            vaultURL: vault, archiveKey: key, deviceSecret: device.secret, stateDir: env.stateDir, others: others,
            inviteCode: state.exists || invite.isEmpty ? nil : invite)
        busy = true
        defer { busy = false }
        let engine = env.engine
        let tokens = env.tokens
        let stateDir = env.stateDir
        let previousAnchor = progress.previousAnchor
        do {
            let (enrolled, anchor) = try await offMain {
                let anchor = try engine.parseArchiveKey(key).anchor
                // The device-list memory kept from before "Set up this phone again" belongs to
                // that archive; a phone set up into another one starts that one's memory afresh.
                if let previousAnchor, previousAnchor != anchor { StateDirectory.forgetMemory(stateDir) }
                return (try engine.enrol(request, tokens: tokens), anchor)
            }
            // 6. Store the read key first, then forget the archive key.
            guard env.secrets.writeString(enrolled.readKey, for: .readKey) else {
                message = "The read key could not be stored on this phone."
                return
            }
            progress.enrolled = .init(
                anchor: anchor, deviceId: enrolled.deviceId, directoryVersion: enrolled.directoryVersion,
                generation: enrolled.generation)
            progress.previousDeviceId = nil
            progress.previousAnchor = nil
            progress.lastStepAt = Date()
            save(progress)
            env.secrets.write(nil, for: .interimArchiveKey)
            answers = [:]
            inviteCode = ""
            message = nil
            onStepDone?(.archive)
            await resume()
        } catch {
            message = Self.enrolMessage(error, invite: invite)
            if case EngineError.signedOut = error { await signedOut() }
        }
    }

    /// What a failed enrolment says. The server refuses an archive created without the invite code
    /// it wants, or with one it does not know, with the code `invite_invalid`.
    static func enrolMessage(_ error: any Error, invite: String) -> String {
        if case EngineError.refused(let text) = error, text.contains("invite_invalid") {
            return invite.isEmpty
                ? "This server creates an archive only with an invite code. Type the one its operator gave you, then tap Create the archive."
                : "The server did not take this invite code: it is unknown, used or expired. Check it, or ask the server's operator for a new one."
        }
        return UserMessage.of(error)
    }

    // MARK: 7. Signal's recovery key

    public var hasSignalKey: Bool { env.secrets.read(.signalBackupKey) != nil }

    /// Turns Signal's recovery key into the backup key and keeps only that.
    @discardableResult
    public func pasteRecoveryKey(_ text: String) -> Bool {
        do {
            let key = try env.engine.signalBackupKey(recoveryKey: text)
            guard env.secrets.write(key, for: .signalBackupKey) else {
                message = "Signal's backup key could not be stored on this phone."
                return false
            }
            message = nil
            stepDone(.recoveryKey)
            return true
        } catch {
            message = UserMessage.of(error)
            return false
        }
    }

    public func setSkipDisappearing(_ skip: Bool) {
        progress.skipDisappearing = skip
        save(progress)
    }

    public func setMediaOnMobileData(_ on: Bool) {
        progress.mediaOnMobileData = on
        save(progress)
    }

    /// Signal writes into the folder Inkluse reads; counted once, before the first import.
    public func signalFolderInUse() {
        guard !progress.firstImportStarted, !progress.signalFolderSeen else { return }
        progress.signalFolderSeen = true
        stepDone(.signalFolder)
    }

    /// "Start import": setup is through.
    public func startFirstImport() {
        progress.firstImportStarted = true
        save(progress)
        step = .home
        onStepDone?(.startImport)
    }

    private func stepDone(_ done: StepDone) {
        progress.lastStepAt = Date()
        save(progress)
        onStepDone?(done)
    }

    /// The archive got a new read key (rotation here or elsewhere).
    public func storeReadKey(_ readKey: String, generation: UInt32? = nil) -> Bool {
        guard env.secrets.writeString(readKey, for: .readKey) else { return false }
        if let generation { progress.enrolled?.generation = generation }
        save(progress)
        return true
    }

    /// The yes to `startOverQuestion`; nothing is set up again without it.
    public func confirmStartOver() { startOverConfirmed = true }

    /// This phone was revoked (marked lost) in the archive's device list: setup again from the
    /// archive step under a new device key, the sign-in and Signal's backup key kept. The old
    /// device's id is remembered so enrolment does not ask about it, and the archive's anchor so
    /// the device-list memory is kept for the same archive. Only after the yes, and only once
    /// `discardRunState` cleared the old device's run state. Returns whether it went ahead.
    @discardableResult
    public func startOver(discardRunState: @MainActor () -> Bool) async -> Bool {
        guard startOverConfirmed else { return false }
        startOverConfirmed = false
        guard discardRunState() else {
            message =
                "This phone's import could not be cleared for setting it up again. Wait until no import runs, then try again."
            return false
        }
        let old = deviceId
        let erased = [SecretItem.deviceKey, .readKey, .interimArchiveKey].map { env.secrets.write(nil, for: $0) }
        guard erased.allSatisfy({ $0 }) else {
            message = "The old device key could not be removed from this phone. Try Set up this phone again once more."
            return false
        }
        var fresh = SetupProgress()
        fresh.vaultURL = progress.vaultURL
        fresh.signedInAt = progress.signedInAt
        fresh.signInDays = progress.signInDays
        fresh.skipDisappearing = progress.skipDisappearing
        fresh.mediaOnMobileData = progress.mediaOnMobileData
        fresh.previousDeviceId = old
        fresh.previousAnchor = progress.enrolled?.anchor
        fresh.lastStepAt = Date()
        save(fresh)
        onStepDone?(.startOver)
        answers = [:]
        await resume()
        return true
    }

    /// The vault refused the sign-in: back to the server screen, the address kept. The stored
    /// sign-in stays until a new one replaces it; only the identity provider refusing its refresh
    /// token erases it (`TokenRefresher`).
    public func signedOut() async {
        step = .server
        if message == nil { message = "This phone was signed out. Sign in again." }
    }

    /// "Sign in again" before the sign-in ends: the server screen, the working sign-in kept until
    /// the new one replaces it.
    public func signInAgain() {
        step = .server
        message = nil
    }

    /// A sign-in is stored: the server screen can go back to where setup was.
    public var hasSignIn: Bool { env.secrets.fetch(.signIn) != .notFound }

    private func save(_ value: SetupProgress) {
        progress = value
        env.progress.save(value)
    }
}

extension ArchiveState {
    /// "This archive has 2 devices.", above the list under Keys.
    public var summaryLine: String {
        guard exists else { return "A new archive will be created." }
        let count = devices.count
        return "This archive has \(count) device\(count == 1 ? "" : "s")."
    }
}
