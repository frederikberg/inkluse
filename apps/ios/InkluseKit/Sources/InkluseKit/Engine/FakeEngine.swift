#if DEBUG

    import Foundation

    // Debug builds only: a release build runs on the import library and nothing else.

    /// What the fake engine plays. Every state a real run reaches only by accident is one field here.
    public struct FakeScript: Codable, Sendable, Equatable {
        public enum Stage: String, Codable, Sendable {
            /// Signal has written nothing into the folder.
            case none
            /// Signal is writing; the newest backup has no completion marker.
            case writing
            case complete
        }

        public enum Ending: String, Codable, Sendable {
            case ok
            /// Media waits for Wi-Fi: every import leaves it for an unmetered network.
            case mediaWaiting
            /// The first import completes; the next one trips the breaker over what it archived, and a
            /// run past it completes.
            case breaker
            /// The first import finds that another device started a new generation.
            case rotatedElsewhere
            /// The check fails on a rule of the reader and produces a diagnostic.
            case unreadable
            /// The first import finds this device revoked in the device list (marked lost from
            /// another device); a device enrolled after that imports.
            case revoked
            /// Every import archives what it reads and leaves out messages the reader refused.
            case framesLeftOut
            /// The first import's media is refused by the vault; the next one sends it.
            case vaultRefused
            /// The first import ends as background runs that get no further do; the next one completes.
            case budgetTooShort
            /// The first import finds the archive's quota full at the server; the next one, after
            /// the operator made room, completes. Its first look says the room is short.
            case archiveFull
        }

        public var name: String
        /// The sign-in already belongs to an archive (its key is `FakeEngine.existingArchiveKey`).
        public var existingArchive: Bool
        /// Devices of that archive other than this one.
        public var otherDevices: Int
        /// What successive checks find; the last stage repeats.
        public var stages: [Stage]
        public var runSteps: Int
        public var stepSeconds: Double
        public var ending: Ending
        /// Signal's backup does not open with `FakeEngine.sampleRecoveryKey`; any other recovery key
        /// opens it.
        public var wrongRecoveryKey: Bool
        /// The server creates an archive only with this invite code, as for a sign-in that is not
        /// one of its operators.
        public var inviteCode: String?

        public init(
            name: String, existingArchive: Bool = false, otherDevices: Int = 0, stages: [Stage] = [.complete],
            runSteps: Int = 60, stepSeconds: Double = 1, ending: Ending = .ok, wrongRecoveryKey: Bool = false,
            inviteCode: String? = nil
        ) {
            self.name = name
            self.existingArchive = existingArchive
            self.otherDevices = otherDevices
            self.stages = stages
            self.runSteps = runSteps
            self.stepSeconds = stepSeconds
            self.ending = ending
            self.wrongRecoveryKey = wrongRecoveryKey
            self.inviteCode = inviteCode
        }

        /// A new sign-in with no archive; Signal's first backup appears over three checks; the import
        /// takes about a minute.
        public static let fresh = FakeScript(name: "fresh", stages: [.none, .writing, .complete])
        public static let existing = FakeScript(name: "existing", existingArchive: true, otherDevices: 1)
        public static let stillWriting = FakeScript(name: "still-writing", stages: [.writing])
        public static let breaker = FakeScript(name: "breaker", runSteps: 10, ending: .breaker)
        public static let rotated = FakeScript(name: "rotated", runSteps: 10, ending: .rotatedElsewhere)
        public static let unreadable = FakeScript(name: "unreadable", ending: .unreadable)
        public static let mediaWaiting = FakeScript(name: "media-waiting", runSteps: 10, ending: .mediaWaiting)
        /// The recovery key pasted first is the wrong one; the person pastes another.
        public static let wrongKey = FakeScript(name: "wrong-key", wrongRecoveryKey: true)
        public static let revoked = FakeScript(name: "revoked", runSteps: 10, ending: .revoked)
        public static let framesLeftOut = FakeScript(name: "frames-left-out", runSteps: 10, ending: .framesLeftOut)
        public static let vaultRefused = FakeScript(name: "vault-refused", runSteps: 10, ending: .vaultRefused)
        public static let budgetTooShort = FakeScript(name: "budget-too-short", runSteps: 10, ending: .budgetTooShort)
        public static let archiveFull = FakeScript(name: "archive-full", runSteps: 10, ending: .archiveFull)
        /// The code the `invite` script's server wants.
        public static let sampleInviteCode = "inv-7Q2M-9KXD"
        public static let invite = FakeScript(name: "invite", runSteps: 10, inviteCode: sampleInviteCode)

        public static let all: [FakeScript] = [
            .fresh, .existing, .stillWriting, .breaker, .rotated, .unreadable, .mediaWaiting, .wrongKey, .revoked,
            .framesLeftOut, .vaultRefused, .budgetTooShort, .archiveFull, .invite,
        ]

        public static func named(_ name: String) -> FakeScript? { all.first { $0.name == name } }
    }

    /// The engine, played from a script. Its vault and its importer state are JSON files in the
    /// directories it is given, so ending the app and starting it again meets the same archive, the
    /// same devices and the same progress, as with the real library.
    ///
    /// Its keys have the shape of the real ones and none of their meaning: an anchor is a plain
    /// (non-cryptographic) digest of the key text.
    public final class FakeEngine: Engine, @unchecked Sendable {
        /// The key of the archive a script with `existingArchive` starts with.
        public static let existingArchiveKey = archiveKeyText([UInt8](repeating: 0x5e, count: 64))
        /// A well-formed key of an archive no script knows.
        public static let foreignArchiveKey = archiveKeyText([UInt8](repeating: 0xab, count: 64))
        /// A recovery key in Signal's shape (64 characters).
        public static let sampleRecoveryKey = String(repeating: "abcd", count: 16)

        public let script: FakeScript
        private let vaultFile: URL
        private let now: @Sendable () -> Date
        private let lock = NSLock()
        /// A fixture walk steps the checks through this when it asks to.
        public let checkGate = CheckGate()
        /// Looks for the sign-in's archives that fail as an unreachable server does, before they
        /// answer again.
        public var failArchiveLookups: Int {
            get { lock.withLock { lookupsToFail } }
            set { lock.withLock { lookupsToFail = newValue } }
        }
        private var lookupsToFail = 0

        public init(script: FakeScript, vaultDirectory: URL, now: @escaping @Sendable () -> Date = { Date() }) {
            self.script = script
            self.vaultFile = vaultDirectory.appendingPathComponent("fake-vault.json")
            self.now = now
            try? FileManager.default.createDirectory(at: vaultDirectory, withIntermediateDirectories: true)
            lock.withLock {
                if !FileManager.default.fileExists(atPath: vaultFile.path) {
                    var vault = Vault()
                    if script.existingArchive { vault.seed(script: script, at: now()) }
                    save(vault)
                }
            }
        }

        // MARK: Keys

        public func newArchiveKey() -> String { Self.archiveKeyText(Self.randomBytes(64)) }

        public func parseArchiveKey(_ text: String) throws -> ArchiveKeyInfo {
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
            guard parts.count == 3, parts[0] == "inkluse-archive-key-1" else {
                throw EngineError.invalidKey("This is not an archive key. It starts with inkluse-archive-key-1.")
            }
            guard parts[1].count == 86, parts[1].allSatisfy(Self.isBase64URL), parts[2] == Self.check(parts[1]) else {
                throw EngineError.invalidKey("This archive key is incomplete or changed. Copy it again in full.")
            }
            return ArchiveKeyInfo(anchor: Self.anchor(of: parts[1]))
        }

        public func sameArchiveKey(_ a: String, _ b: String) -> Bool {
            a.trimmingCharacters(in: .whitespacesAndNewlines) == b.trimmingCharacters(in: .whitespacesAndNewlines)
        }

        public func signalBackupKey(recoveryKey: String) throws -> Data { try Self.backupKey(of: recoveryKey) }

        static func backupKey(of recoveryKey: String) throws -> Data {
            let compact = recoveryKey.filter { !$0.isWhitespace && $0 != "-" }
            guard compact.count == 64, compact.allSatisfy({ $0.isLetter || $0.isNumber }) else {
                throw EngineError.invalidKey("Signal's recovery key has 64 letters and digits.")
            }
            return Data(digest(compact).prefix(32))
        }

        public func newDevice() -> DeviceKeys {
            let secret = Data(Self.randomBytes(32))
            return DeviceKeys(deviceSecret: secret, deviceId: Self.deviceId(of: secret))
        }

        // MARK: Setup and owner acts

        public func myArchives(vaultURL: String, tokens: any TokenProvider) throws -> [ArchiveSummary] {
            try authenticate(tokens)
            let fails = lock.withLock {
                defer { lookupsToFail = max(0, lookupsToFail - 1) }
                return lookupsToFail > 0
            }
            if fails { throw EngineError.unavailable("The server could not be reached.") }
            return lock.withLock {
                load().archives.values.filter(\.member).sorted { $0.createdAt < $1.createdAt }
                    .map { ArchiveSummary(anchor: $0.anchor, role: "admin", createdAt: $0.createdAt) }
            }
        }

        public func look(vaultURL: String, archiveKey: String, tokens: any TokenProvider) throws -> ArchiveState {
            try authenticate(tokens)
            let anchor = try parseArchiveKey(archiveKey).anchor
            return lock.withLock {
                load().archives[anchor]?.state
                    ?? ArchiveState(exists: false, directoryVersion: 0, generation: 0, devices: [])
            }
        }

        public func enrol(_ request: EnrolRequest, tokens: any TokenProvider) throws -> Enrolled {
            try authenticate(tokens)
            let anchor = try parseArchiveKey(request.archiveKey).anchor
            let deviceId = Self.deviceId(of: request.deviceSecret)
            let at = now()
            // As the library refuses it: the state directory remembers another archive's device list.
            if let remembered = Self.rememberedAnchor(in: request.stateDir), remembered != anchor {
                throw EngineError.failed("The state directory holds the memory of another archive.")
            }
            return try lock.withLock {
                var vault = load()
                if vault.archives[anchor] == nil, let wanted = script.inviteCode, request.inviteCode != wanted {
                    // As the server answers: 403 with the contract's code.
                    throw EngineError.refused(
                        "vault answered 403 invite_invalid: the invite code is missing or unknown")
                }
                var archive =
                    vault.archives[anchor]
                    ?? Vault.Archive(
                        anchor: anchor, createdAt: at, directoryVersion: 0, generation: 1, devices: [], member: true)
                var changed = false
                for other in request.others {
                    guard let index = archive.devices.firstIndex(where: { $0.id == other.device }) else {
                        throw EngineError.refused("The device list does not hold \(other.device).")
                    }
                    switch other.action {
                    case .stopWatching where archive.devices[index].watched:
                        archive.devices[index].watched = false
                        changed = true
                    case .revoke where !archive.devices[index].revoked:
                        archive.devices[index].revoked = true
                        archive.devices[index].watched = false
                        archive.generation += 1
                        changed = true
                    default:
                        break
                    }
                }
                if !archive.devices.contains(where: { $0.id == deviceId }) {
                    archive.devices.append(
                        Vault.Device(
                            id: deviceId, software: nil, enrolledAt: at, watched: true, revoked: false,
                            lastCheckpointAt: nil))
                    changed = true
                }
                if changed { archive.directoryVersion += 1 }
                archive.member = true
                vault.archives[anchor] = archive
                save(vault)
                Self.remember(archive, in: request.stateDir)
                return Enrolled(
                    readKey: Self.readKey(anchor: anchor, generation: archive.generation), deviceId: deviceId,
                    directoryVersion: archive.directoryVersion, generation: archive.generation)
            }
        }

        public func issueReadKey(vaultURL: String, archiveKey: String, stateDir: String, tokens: any TokenProvider)
            throws
            -> String
        {
            try authenticate(tokens)
            let anchor = try parseArchiveKey(archiveKey).anchor
            return try lock.withLock {
                guard let archive = load().archives[anchor] else {
                    throw EngineError.refused("This key belongs to no archive here.")
                }
                return Self.readKey(anchor: anchor, generation: archive.generation)
            }
        }

        public func rotate(vaultURL: String, archiveKey: String, stateDir: String, tokens: any TokenProvider) throws
            -> String
        {
            try authenticate(tokens)
            let anchor = try parseArchiveKey(archiveKey).anchor
            return try lock.withLock {
                var vault = load()
                guard var archive = vault.archives[anchor] else {
                    throw EngineError.refused("This key belongs to no archive here.")
                }
                archive.generation += 1
                archive.directoryVersion += 1
                vault.archives[anchor] = archive
                save(vault)
                return Self.readKey(anchor: anchor, generation: archive.generation)
            }
        }

        public func retire(
            vaultURL: String, archiveKey: String, stateDir: String, device: String, action: OtherDeviceAction,
            tokens: any TokenProvider
        ) throws -> ArchiveState {
            try authenticate(tokens)
            let anchor = try parseArchiveKey(archiveKey).anchor
            return try lock.withLock {
                var vault = load()
                guard var archive = vault.archives[anchor],
                    let index = archive.devices.firstIndex(where: { $0.id == device })
                else { throw EngineError.refused("The device list does not hold this device.") }
                archive.devices[index].watched = false
                if action == .revoke {
                    archive.devices[index].revoked = true
                    archive.generation += 1
                }
                archive.directoryVersion += 1
                vault.archives[anchor] = archive
                save(vault)
                return archive.state
            }
        }

        // MARK: Runs

        public func importer(stateDir: String, software: String) throws -> any Importer {
            FakeImporter(engine: self, stateDir: URL(fileURLWithPath: stateDir))
        }

        public func pathSource(root: String) -> any Source { FakePathSource(root: root) }

        /// Called by a run: whether the read key's generation is behind the archive's, after playing a
        /// rotation on another device when the script says so.
        fileprivate func readKeyIsBehind(_ readKey: String, rotateFirst: Bool) -> Bool {
            lock.withLock {
                var vault = load()
                guard let (anchorPrefix, generation) = Self.parseReadKey(readKey),
                    var archive = vault.archives.values.first(where: { $0.anchor.hasPrefix(anchorPrefix) })
                else { return true }
                if rotateFirst, archive.generation == generation {
                    archive.generation += 1
                    archive.directoryVersion += 1
                    vault.archives[archive.anchor] = archive
                    save(vault)
                }
                return generation < archive.generation
            }
        }

        /// Called by a run of a `revoked` script: whether this device is revoked, after playing the
        /// revocation from another device on the first device to import.
        fileprivate func deviceIsRevoked(_ deviceSecret: Data, revokeFirst: Bool) -> Bool {
            let device = Self.deviceId(of: deviceSecret)
            return lock.withLock {
                var vault = load()
                guard var archive = vault.archives.values.first(where: { $0.devices.contains { $0.id == device } }),
                    let index = archive.devices.firstIndex(where: { $0.id == device })
                else { return false }
                if revokeFirst, !archive.devices.contains(where: \.revoked) {
                    archive.devices[index].revoked = true
                    archive.devices[index].watched = false
                    archive.generation += 1
                    archive.directoryVersion += 1
                    vault.archives[archive.anchor] = archive
                    save(vault)
                }
                return archive.devices[index].revoked
            }
        }

        /// What the library keeps in the state directory as the device-list memory, in the fake's
        /// own form: the newest version seen.
        private static func remember(_ archive: Vault.Archive, in stateDir: String) {
            let url = URL(fileURLWithPath: stateDir).appendingPathComponent(StateDirectory.memoryFile)
            try? FileManager.default.createDirectory(
                at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            let memory = ["anchor": archive.anchor, "directoryVersion": String(archive.directoryVersion)]
            if let data = try? JSONEncoder().encode(memory) { try? data.write(to: url, options: .atomic) }
        }

        private static func rememberedAnchor(in stateDir: String) -> String? {
            let url = URL(fileURLWithPath: stateDir).appendingPathComponent(StateDirectory.memoryFile)
            guard let data = try? Data(contentsOf: url),
                let memory = try? JSONDecoder().decode([String: String].self, from: data)
            else { return nil }
            return memory["anchor"]
        }

        fileprivate func recordCheckpoint(readKey: String, at: Date) {
            lock.withLock {
                var vault = load()
                guard let (anchorPrefix, _) = Self.parseReadKey(readKey),
                    var archive = vault.archives.values.first(where: { $0.anchor.hasPrefix(anchorPrefix) })
                else { return }
                for index in archive.devices.indices where !archive.devices[index].revoked {
                    archive.devices[index].lastCheckpointAt = at
                }
                vault.archives[archive.anchor] = archive
                save(vault)
            }
        }

        fileprivate var currentTime: Date { now() }

        private func authenticate(_ tokens: any TokenProvider) throws {
            do {
                _ = try tokens.token(forceRefresh: false)
            } catch {
                throw EngineError.signedOut
            }
        }

        // MARK: Fake vault

        struct Vault: Codable {
            struct Device: Codable {
                var id: String
                var software: String?
                var enrolledAt: Date
                var watched: Bool
                var revoked: Bool
                var lastCheckpointAt: Date?
            }

            struct Archive: Codable {
                var anchor: String
                var createdAt: Date
                var directoryVersion: UInt64
                var generation: UInt32
                var devices: [Device]
                /// Whether this sign-in is a member.
                var member: Bool

                var state: ArchiveState {
                    ArchiveState(
                        exists: true, directoryVersion: directoryVersion, generation: generation,
                        devices: devices.map {
                            ArchiveDevice(
                                id: $0.id, software: $0.software, enrolledAt: $0.enrolledAt, watched: $0.watched,
                                revoked: $0.revoked, lastCheckpointAt: $0.lastCheckpointAt,
                                lastSealAt: $0.lastCheckpointAt,
                                recordsAfterLastSeal: $0.lastCheckpointAt == nil ? 0 : 212)
                        })
                }
            }

            var archives: [String: Archive] = [:]

            mutating func seed(script: FakeScript, at date: Date) {
                let anchor = FakeEngine.anchor(of: String(FakeEngine.existingArchiveKey.split(separator: ".")[1]))
                let devices = (0..<script.otherDevices).map { index in
                    Device(
                        id: String(format: "%032x", index + 1), software: "Inkluse for iPhone 0.1.0 (iPhone)",
                        enrolledAt: date.addingTimeInterval(-86_400 * 120), watched: true, revoked: false,
                        lastCheckpointAt: date.addingTimeInterval(-86_400 * 3))
                }
                archives[anchor] = Archive(
                    anchor: anchor, createdAt: date.addingTimeInterval(-86_400 * 120), directoryVersion: 7,
                    generation: 2,
                    devices: devices, member: true)
            }
        }

        private func load() -> Vault {
            guard let data = try? Data(contentsOf: vaultFile),
                let vault = try? JSONDecoder().decode(Vault.self, from: data)
            else { return Vault() }
            return vault
        }

        private func save(_ vault: Vault) {
            if let data = try? JSONEncoder().encode(vault) { try? data.write(to: vaultFile, options: .atomic) }
        }

        // MARK: Text forms

        /// `inkluse-archive-key-1.<86 base64url>.<check>`, the shape of the real text form; the check
        /// here is the fake's own.
        static func archiveKeyText(_ bytes: [UInt8]) -> String {
            let body = Pkce.base64URL(Data(bytes))
            return "inkluse-archive-key-1.\(body).\(check(body))"
        }

        /// `inkluse-read-key-1.<payload>.<check>`; the fake's payload names the archive and generation.
        static func readKey(anchor: String, generation: UInt32) -> String {
            let payload = Pkce.base64URL(Data("\(anchor.prefix(16)):\(generation):\(randomHex(bytes: 24))".utf8))
            return "inkluse-read-key-1.\(payload).\(check(payload))"
        }

        static func parseReadKey(_ text: String) -> (anchorPrefix: String, generation: UInt32)? {
            let parts = text.split(separator: ".").map(String.init)
            guard parts.count == 3, parts[0] == "inkluse-read-key-1", parts[2] == check(parts[1]) else { return nil }
            var base64 = parts[1].replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            while base64.count % 4 != 0 { base64 += "=" }
            guard let data = Data(base64Encoded: base64), let payload = String(data: data, encoding: .utf8) else {
                return nil
            }
            let fields = payload.split(separator: ":")
            guard fields.count == 3, let generation = UInt32(fields[1]) else { return nil }
            return (String(fields[0]), generation)
        }

        static func check(_ body: String) -> String {
            Pkce.base64URL(Data(digest("check:" + body).prefix(6)))
        }

        static func isBase64URL(_ character: Character) -> Bool {
            character.isASCII && (character.isLetter || character.isNumber || character == "-" || character == "_")
        }

        static func anchor(of key: String) -> String {
            digest(key).map { String(format: "%02x", $0) }.joined()
        }

        static func deviceId(of secret: Data) -> String {
            digest(secret.map { String(format: "%02x", $0) }.joined()).prefix(16).map { String(format: "%02x", $0) }
                .joined()
        }

        /// 64 bytes of FNV-1a over the text with eight different seeds: stable, and nothing more.
        static func digest(_ text: String) -> [UInt8] {
            (0..<8).flatMap { round -> [UInt8] in
                var hash: UInt64 = 0xcbf2_9ce4_8422_2325 ^ UInt64(round)
                for byte in text.utf8 {
                    hash ^= UInt64(byte)
                    hash = hash &* 0x0000_0100_0000_01b3
                }
                return (0..<8).map { UInt8(truncatingIfNeeded: hash >> (8 * $0)) }
            }
        }

        static func randomBytes(_ count: Int) -> [UInt8] {
            var generator = SystemRandomNumberGenerator()
            return (0..<count).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
        }

        static func randomHex(bytes: Int) -> String { randomBytes(bytes).map { String(format: "%02x", $0) }.joined() }
    }

    struct FakePathSource: Source {
        let root: String

        func list(dir: String) throws -> [SourceEntry] {
            let url = URL(fileURLWithPath: root).appendingPathComponent(dir)
            let names = (try? FileManager.default.contentsOfDirectory(atPath: url.path)) ?? []
            return names.sorted().map { name in
                var isDir: ObjCBool = false
                _ = FileManager.default.fileExists(atPath: url.appendingPathComponent(name).path, isDirectory: &isDir)
                return SourceEntry(name: name, size: 0, isDir: isDir.boolValue)
            }
        }

        func open(path: String) throws -> Int32 { -1 }
    }

    /// The fake's importer: its state is a JSON file in the state directory.
    final class FakeImporter: Importer, @unchecked Sendable {
        struct Saved: Codable {
            var checks = 0
            var imports = 0
            var phoneClock: Date?
            var sourceClock: Date?
            /// When the first import began: the clocks count from it until a run closes, as the
            /// library takes it.
            var firstRunAt: Date?
            var lastResult: RunResult?
            var reason: RunReason?
            var mediaWaitingBytes: UInt64 = 0
            var breaker: Bool = false
            var framesLeftOut: UInt64 = 0
            var diagnostic: String?
            /// The reason only the person can end that stands, and since when, as the library keeps it.
            var needsYouReason: RunReason?
            var needsYouAt: Date?
            var archiveFull: ArchiveFull?
            /// An import sent the backup's media (all but what waits); later imports send a night's.
            var mediaSent = false
            /// An import went past the breaker; it does not trip again.
            var breakerPassed = false
        }

        private let engine: FakeEngine
        private let stateFile: URL
        private let lock = NSLock()
        private var cancelled = false

        init(engine: FakeEngine, stateDir: URL) {
            self.engine = engine
            try? FileManager.default.createDirectory(at: stateDir, withIntermediateDirectories: true)
            self.stateFile = stateDir.appendingPathComponent("fake-importer.json")
        }

        func cancel() {
            lock.withLock { cancelled = true }
            engine.checkGate.wake()
        }

        func expire() { cancel() }

        func forgetDevice() throws {
            try? FileManager.default.removeItem(at: stateFile)
        }

        func rememberFailure(reason: RunReason, detail: String) throws {
            var state = load()
            state.diagnostic = "Inkluse diagnostic\nstep: start\nerror: \(detail)"
            _ = finish(&state, .failed, reason)
        }

        private var isCancelled: Bool { lock.withLock { cancelled } }

        func run(
            keys: RunKeys, source: any Source, tokens: any TokenProvider, listener: any RunListener, mode: RunMode
        ) throws -> RunOutcome {
            // A cancel that arrives before the run gets going still ends it; it is spent when the run returns.
            defer { lock.withLock { cancelled = false } }
            if case .check = mode { engine.checkGate.admit() }
            let script = engine.script
            var state = load()
            let stage = script.stages[min(state.checks, script.stages.count - 1)]
            let snapshotAt = engine.currentTime.addingTimeInterval(-3_600)
            Self.placeSignalBackup(in: source, stage: stage)

            switch mode {
            case .check:
                state.checks += 1
                save(state)
                if script.wrongRecoveryKey, keys.signalBackupKey == Self.wrongBackupKey {
                    return outcome(.failed, .wrongSignalKey)
                }
                if script.ending == .unreadable {
                    state.diagnostic = Self.sampleDiagnostic
                    save(state)
                    return outcome(.failed, .unreadableBackup, diagnostic: Self.sampleDiagnostic)
                }
                switch stage {
                case .none: return outcome(.waiting, .noBackup)
                case .writing: return outcome(.waiting, .signalStillWriting)
                case .complete:
                    return RunOutcome(
                        result: .ok, reason: nil,
                        report: RunReport(
                            snapshotWrittenAt: snapshotAt,
                            firstLook: Self.sampleFirstLook(
                                now: engine.currentTime, roomShort: script.ending == .archiveFull)),
                        diagnostic: nil)
                }

            case .importing(let meteredOK, _, let pastBreaker, _):
                do {
                    _ = try tokens.token(forceRefresh: false)
                } catch {
                    return finish(&state, .failed, .signedOut)
                }
                guard stage == .complete else { return finish(&state, .waiting, .signalStillWriting) }
                // As the library notes an import under way: an app ended before the run closes
                // finds it stopped.
                state.firstRunAt = state.firstRunAt ?? engine.currentTime
                state.lastResult = .cancelled
                state.reason = nil
                save(state)
                let firstImport = state.imports == 0
                state.imports += 1
                if script.ending == .revoked, engine.deviceIsRevoked(keys.deviceSecret, revokeFirst: firstImport) {
                    return finish(&state, .failed, .revoked)
                }
                if engine.readKeyIsBehind(keys.readKey, rotateFirst: firstImport && script.ending == .rotatedElsewhere)
                {
                    return finish(&state, .failed, .rotatedElsewhere)
                }
                // A breaker compares with what is archived, so it trips only once something is.
                if script.ending == .breaker, !pastBreaker, !state.breakerPassed, state.sourceClock != nil {
                    state.breaker = true
                    state.diagnostic = Self.sampleDiagnostic
                    return finish(&state, .failed, .breaker)
                }
                if state.breaker { state.breakerPassed = true }
                state.breaker = false
                if firstImport, script.ending == .budgetTooShort {
                    return finish(&state, .unfinished, .budgetTooShort, readKey: keys.readKey)
                }
                if firstImport, script.ending == .archiveFull {
                    state.archiveFull = ArchiveFull(
                        code: "quota_exceeded", room: ArchiveRoom(usedBytes: Self.quota, quotaBytes: Self.quota))
                    state.diagnostic = nil
                    return finish(&state, .failed, .archiveFull, readKey: keys.readKey)
                }
                state.archiveFull = nil
                let total = UInt64(max(script.runSteps, 1))
                let metered = !meteredOK || script.ending == .mediaWaiting
                // What this run has to send: the backup's media, or once that went up a night's.
                let media = state.mediaSent ? Self.nightMediaBytes : Self.mediaOnPhoneBytes
                let bytesTotal = metered ? 0 : media
                for step in 0..<total {
                    if step == min(5, total - 1) { engine.checkGate.holdImport { isCancelled } }
                    if isCancelled {
                        let left = media - bytesTotal / total * step
                        return finish(&state, .cancelled, nil, readKey: keys.readKey, mediaLeft: left)
                    }
                    let fraction = Double(step) / Double(total)
                    let phase: RunPhase =
                        fraction < 0.1 ? .scanning : fraction < 0.4 ? .text : fraction < 0.95 ? .media : .sealing
                    listener.progress(
                        phase: phase, done: step, total: total, bytesSent: bytesTotal / total * step,
                        bytesTotal: bytesTotal)
                    if script.stepSeconds > 0 { Thread.sleep(forTimeInterval: script.stepSeconds) }
                }
                listener.progress(
                    phase: .sealing, done: total, total: total, bytesSent: bytesTotal, bytesTotal: bytesTotal)
                state.sourceClock = snapshotAt
                let refused = firstImport && script.ending == .vaultRefused
                let mediaWaiting = metered || refused
                state.mediaSent = state.mediaSent || !metered
                let left = metered ? media : refused ? Self.refusedFileBytes : 0
                state.framesLeftOut = script.ending == .framesLeftOut ? 3 : 0
                state.diagnostic = state.framesLeftOut > 0 ? Self.sampleDiagnostic : nil
                let reason: RunReason? =
                    refused ? .vaultRefused : state.framesLeftOut > 0 ? .framesLeftOut : metered ? .meteredNetwork : nil
                return finish(
                    &state, mediaWaiting ? .okMediaWaiting : .ok, reason, readKey: keys.readKey,
                    messagesNew: Self.messages, mediaLeft: left,
                    report: RunReport(framesRefused: state.framesLeftOut, mediaRefused: refused ? 1 : 0))
            }
        }

        /// The judge's thresholds and the repeat of config/import.json5, as the library applies them.
        static let warningAge: TimeInterval = 48 * 3_600
        static let alarmAge: TimeInterval = 72 * 3_600
        static let repeatEvery: TimeInterval = 72 * 3_600
        static let setupReminderAfter: TimeInterval = 24 * 3_600
        /// The archive's quota at the fake server: 50 GB.
        static let quota: UInt64 = 50_000_000_000

        // The backup on the fake phone. Every number the fake shows follows from these, so its
        // screens show states a phone can be in (FakeNumbersTests states the relations).
        static let messages: UInt64 = 412_318
        static let attachments: UInt64 = 18_204
        static let attachmentsNotOnPhone: UInt64 = 97
        static let attachmentBytes: UInt64 = 31_200_000_000
        /// The attachments this phone holds, which is what an import sends.
        static let mediaOnPhoneBytes = attachmentBytes / attachments * (attachments - attachmentsNotOnPhone)
        /// Signal's backup folder: the attachments it holds and its main file.
        static let signalBackupBytes = mediaOnPhoneBytes + 380_000_000
        /// The new media of a later night.
        static let nightMediaBytes: UInt64 = 312_000_000
        /// The file the vault refuses in a `vaultRefused` script.
        static let refusedFileBytes: UInt64 = 48_000_000
        /// Of the archived messages, those the breaker finds changed.
        static let breakerChanged: UInt64 = 2_341

        func status(now: Date) throws -> LocalStatus {
            let state = load()
            let behind = state.lastResult.map { [RunResult.unfinished, .cancelled, .failed].contains($0) } ?? false
            func level(_ clock: Date?) -> LocalStatus.ClockLevel? {
                clock.map {
                    let age = now.timeIntervalSince($0)
                    return age > Self.alarmAge ? .alarm : age > Self.warningAge ? .warning : .fresh
                }
            }
            return LocalStatus(
                phoneClock: state.phoneClock, sourceClock: state.sourceClock, lastResult: state.lastResult,
                reason: state.reason,
                // Until an import archived something, every message of the backup waits.
                waiting: .init(
                    messages: state.imports > 0 && state.sourceClock == nil ? Self.messages : 0,
                    mediaBytes: state.mediaWaitingBytes, forSignal: false),
                breaker: state.breaker ? .init(known: Self.messages, changed: Self.breakerChanged) : nil,
                notify: .init(
                    sourceStaleAt: (state.sourceClock ?? state.firstRunAt)?.addingTimeInterval(Self.alarmAge),
                    sourceStale: behind ? .importBehind : .noNewBackup,
                    notRunningAt: (state.phoneClock ?? state.firstRunAt)?.addingTimeInterval(Self.alarmAge),
                    needsYou: Self.needsYou(state),
                    needsYouAt: state.needsYouAt, repeatEvery: Self.repeatEvery,
                    setupReminderAfter: Self.setupReminderAfter),
                framesLeftOut: state.framesLeftOut, diagnostic: state.diagnostic,
                phoneClockLevel: level(state.phoneClock), sourceClockLevel: level(state.sourceClock),
                archiveFull: state.reason == .archiveFull ? state.archiveFull : nil)
        }

        /// The reason only the person can end that stands: the last run's, or messages left out.
        private static func needsYou(_ state: Saved) -> RunReason? {
            if let reason = state.reason, PhoneState(reason).notify == .needsYou { return reason }
            return state.framesLeftOut > 0 ? .framesLeftOut : nil
        }

        private func outcome(_ result: RunResult, _ reason: RunReason?, diagnostic: String? = nil) -> RunOutcome {
            RunOutcome(result: result, reason: reason, report: RunReport(), diagnostic: diagnostic)
        }

        /// - Parameter mediaLeft: the media that waits after this run; `nil` keeps what waited,
        ///   unless the backup's media never went up, which then all waits.
        private func finish(
            _ state: inout Saved, _ result: RunResult, _ reason: RunReason?, readKey: String? = nil,
            messagesNew: UInt64 = 0, mediaLeft: UInt64? = nil,
            report: RunReport = RunReport()
        ) -> RunOutcome {
            let at = engine.currentTime
            if let mediaLeft {
                state.mediaWaitingBytes = mediaLeft
            } else if !state.mediaSent {
                state.mediaWaitingBytes = Self.mediaOnPhoneBytes
            }
            state.phoneClock = at
            state.lastResult = result
            state.reason = reason
            let standing = Self.needsYou(state)
            if standing != state.needsYouReason {
                state.needsYouReason = standing
                state.needsYouAt = standing == nil ? nil : at
            }
            if result == .ok || result == .okMediaWaiting, state.framesLeftOut == 0 { state.diagnostic = nil }
            save(state)
            if let readKey { engine.recordCheckpoint(readKey: readKey, at: at) }
            var report = report
            report.snapshotWrittenAt = state.sourceClock
            report.messagesNew = messagesNew
            return RunOutcome(result: result, reason: reason, report: report, diagnostic: nil)
        }

        private func load() -> Saved {
            guard let data = try? Data(contentsOf: stateFile),
                let state = try? JSONDecoder().decode(Saved.self, from: data)
            else { return Saved() }
            return state
        }

        private func save(_ state: Saved) {
            if let data = try? JSONEncoder().encode(state) { try? data.write(to: stateFile, options: .atomic) }
        }

        /// The backup key of `FakeEngine.sampleRecoveryKey`, which a `wrongRecoveryKey` script does not
        /// open Signal's backup with.
        static let wrongBackupKey = (try? FakeEngine.backupKey(of: FakeEngine.sampleRecoveryKey))

        /// `roomShort`: the archive at the server has less room left than the attachments take.
        static func sampleFirstLook(now: Date, roomShort: Bool = false) -> FirstLook {
            FirstLook(
                messages: messages, chats: 214, firstMessageAt: Date(timeIntervalSince1970: 1_457_000_000),
                lastMessageAt: now.addingTimeInterval(-86_400), attachments: attachments,
                attachmentBytes: attachmentBytes, attachmentsMissing: attachmentsNotOnPhone,
                signalBackupBytes: signalBackupBytes, disappearingChats: 12,
                disappearingMessages: 4_010, signalVersion: "8.41.0.2075",
                archiveRoom: ArchiveRoom(usedBytes: roomShort ? 40_000_000_000 : 0, quotaBytes: quota))
        }

        /// Plays Signal's side of the folder: the backup the first look describes lies in it at that
        /// size, as a sparse file that takes no room, half of it while Signal is still writing.
        static func placeSignalBackup(in source: any Source, stage: FakeScript.Stage) {
            guard let root = (source as? FakePathSource)?.root, stage != .none else { return }
            let file = URL(fileURLWithPath: root).appendingPathComponent(signalBackupFile)
            let manager = FileManager.default
            try? manager.createDirectory(atPath: root, withIntermediateDirectories: true)
            if !manager.fileExists(atPath: file.path) { manager.createFile(atPath: file.path, contents: nil) }
            guard let handle = try? FileHandle(forWritingTo: file) else { return }
            defer { try? handle.close() }
            try? handle.truncate(atOffset: stage == .complete ? signalBackupBytes : signalBackupBytes / 2)
        }

        static let signalBackupFile = "fixture-signal-backup"

        static let sampleDiagnostic = """
            Inkluse diagnostic
            step: frame rule
            app: Inkluse for iPhone (fixture)
            signal version: 8.41.0.2075
            folder: SignalBackups/ 1 snapshot, files main metadata files, 18204 attachment files
            frames: account 1, recipient 431, chat 214, chat item 412318
            rule: Message.number 7 unknown in ChatItem
            """
    }

#endif
