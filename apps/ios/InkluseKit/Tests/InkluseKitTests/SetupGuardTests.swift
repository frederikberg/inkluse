import Foundation
import XCTest

#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif

@testable import InkluseKit

/// What keeps a set-up phone set up: a store that answers wrongly for a moment, a setup file of
/// another version, an app ended at the wrong time, a sign-in a filter refused, a paste-back from
/// the app's own copy, and setting the phone up again after it was revoked.
@MainActor
final class SetupGuardTests: XCTestCase {
    private var directory: URL!

    override func setUp() async throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    }

    /// A phone that finished setup: every item in place, the first import started.
    private func finishedPhone() -> (MemorySecretStore, MemoryProgressStore) {
        let secrets = MemorySecretStore()
        secrets.writeJSON(
            OidcTokens(accessToken: "token", issuer: "https://id.example.org", clientId: "app"), for: .signIn)
        secrets.writeJSON(StoredDeviceKey(secret: Data(repeating: 7, count: 32), id: "device-1"), for: .deviceKey)
        secrets.writeString("read-key", for: .readKey)
        secrets.write(Data(repeating: 9, count: 32), for: .signalBackupKey)
        var progress = SetupProgress()
        progress.vaultURL = "https://vault.example.org"
        progress.choice = .create
        progress.keyConfirmed = true
        progress.enrolled = .init(anchor: "anchor", deviceId: "device-1", directoryVersion: 1, generation: 1)
        progress.firstImportStarted = true
        return (secrets, MemoryProgressStore(progress))
    }

    private func model(
        secrets: any SecretStore, progress: any ProgressStore, engine: FakeEngine? = nil,
        ownCopyOnClipboard: @escaping @MainActor @Sendable () -> Bool = { false }
    ) -> SetupModel {
        let holder = OidcTokenHolder(nil, reload: { secrets.readJSON(OidcTokens.self, .signIn) })
        return SetupModel(
            environment: SetupEnvironment(
                engine: engine ?? FakeEngine(script: .fresh, vaultDirectory: directory.appendingPathComponent("vault")),
                secrets: secrets, progress: progress,
                tokens: BlockingTokenProvider { _ in
                    guard let token = holder.tokens?.accessToken else { throw EngineError.signedOut }
                    return token
                },
                tokenHolder: holder, stateDir: directory.appendingPathComponent("state").path,
                signIn: { _ in
                    SignInResult(
                        tokens: OidcTokens(accessToken: "token", issuer: "https://id.example.org", clientId: "app"),
                        signedInAt: Date(), signInDays: 180)
                },
                ownCopyOnClipboard: ownCopyOnClipboard))
    }

    /// A store whose next read of one item is refused, as the Keychain refuses a read for the
    /// moment; the item itself stays where it is.
    private final class RefusingOnce: SecretStore, @unchecked Sendable {
        let base: MemorySecretStore
        private let item: SecretItem
        private let lock = NSLock()
        private var refused = false

        init(_ base: MemorySecretStore, refusing item: SecretItem) {
            self.base = base
            self.item = item
        }

        func fetch(_ item: SecretItem) -> Stored<Data> {
            let refuse = lock.withLock { () -> Bool in
                guard item == self.item, !refused else { return false }
                refused = true
                return true
            }
            return refuse ? .unreadable : base.fetch(item)
        }

        @discardableResult func write(_ data: Data?, for item: SecretItem) -> Bool { base.write(data, for: item) }
    }

    private func assertStillSetUp(
        _ secrets: MemorySecretStore, _ progress: any ProgressStore, file: StaticString = #filePath, line: UInt = #line
    ) {
        XCTAssertNotNil(secrets.read(.deviceKey), "the device key is still on the phone", file: file, line: line)
        XCTAssertNotNil(secrets.read(.readKey), "the read key is still on the phone", file: file, line: line)
        XCTAssertNotNil(
            secrets.read(.signalBackupKey), "Signal's backup key is still on the phone", file: file, line: line)
        XCTAssertNotNil(secrets.read(.signIn), "the sign-in is still on the phone", file: file, line: line)
        XCTAssertNotNil(progress.load()?.enrolled, "the phone is still enrolled", file: file, line: line)
    }

    // MARK: A read that fails erases nothing

    func testAKeyThatCannotBeReadOnceIsNotErased() async throws {
        let (secrets, progress) = finishedPhone()
        let setup = model(secrets: RefusingOnce(secrets, refusing: .deviceKey), progress: progress)
        await setup.resume()
        assertStillSetUp(secrets, progress)
    }

    func testProgressAnEarlierVersionWroteStillLoads() async throws {
        let (secrets, memory) = finishedPhone()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let file = directory.appendingPathComponent("setup.json")
        // What a version without the later fields wrote.
        var written = try XCTUnwrap(
            JSONSerialization.jsonObject(with: JSONEncoder().encode(try XCTUnwrap(memory.load()))) as? [String: Any])
        for field in ["mediaOnMobileData", "skipDisappearing", "keyConfirmed"] { written.removeValue(forKey: field) }
        try JSONSerialization.data(withJSONObject: written).write(to: file)
        let store = FileProgressStore(url: file)

        XCTAssertNotNil(store.load(), "the file of an earlier version is read")
        let setup = model(secrets: secrets, progress: store)
        await setup.resume()
        XCTAssertEqual(setup.step, .home)
        assertStillSetUp(secrets, store)
    }

    func testASetupFileThatDoesNotReadErasesNoKey() async throws {
        let (secrets, _) = finishedPhone()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let file = directory.appendingPathComponent("setup.json")
        try Data("{ not json".utf8).write(to: file)
        let store = FileProgressStore(url: file)
        XCTAssertEqual(store.fetch(), .unreadable)

        let setup = model(secrets: secrets, progress: store)
        await setup.resume()
        XCTAssertNotNil(secrets.read(.deviceKey), "a file that is there and does not read is no reinstall")
        XCTAssertNotNil(secrets.read(.readKey))
        XCTAssertNotNil(setup.message, "and the screen says so")
    }

    func testTheFileStoresTellMissingFromUnreadable() async throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let secretsFile = directory.appendingPathComponent("secrets.json")
        let secrets = FileSecretStore(url: secretsFile)
        XCTAssertEqual(secrets.fetch(.readKey), .notFound)
        XCTAssertTrue(secrets.writeString("read-key", for: .readKey))
        XCTAssertEqual(secrets.fetch(.deviceKey), .notFound, "another item of a readable file is missing")
        XCTAssertEqual(secrets.readString(.readKey), "read-key")

        try Data("garbage".utf8).write(to: secretsFile)
        XCTAssertEqual(secrets.fetch(.readKey), .unreadable)
        XCTAssertFalse(secrets.write(nil, for: .deviceKey), "a file that does not read is not overwritten")

        let progress = FileProgressStore(url: directory.appendingPathComponent("setup.json"))
        XCTAssertEqual(progress.fetch(), .notFound)
    }

    /// A background task's process erases nothing at start, even where what is stored calls for
    /// it; the next start in front does.
    func testOnlyAProcessInFrontErasesAtStart() async throws {
        let (secrets, progress) = finishedPhone()
        secrets.write(nil, for: .deviceKey)

        var setup = model(secrets: secrets, progress: progress)
        await setup.resume(mayErase: false)
        XCTAssertNotNil(secrets.read(.readKey), "a background start erases nothing")
        XCTAssertNotNil(progress.load()?.enrolled)
        XCTAssertTrue(setup.putRightLater)

        setup = model(secrets: secrets, progress: progress)
        await setup.resume(mayErase: true)
        XCTAssertNil(secrets.read(.readKey), "a transferred phone starts over once a person opens it")
        XCTAssertNil(progress.load()?.enrolled)
        XCTAssertEqual(setup.step, .server)
    }

    func testTheArchiveKeyDoesNotOutliveEnrolment() async throws {
        let (secrets, progress) = finishedPhone()
        // Enrolment stores the read key and the step, then erases the interim item; the app was
        // ended before that last step.
        secrets.writeString("inkluse-archive-key-1.left-behind", for: .interimArchiveKey)

        let setup = model(secrets: secrets, progress: progress)
        await setup.resume()

        XCTAssertEqual(setup.step, .home)
        XCTAssertNil(secrets.read(.interimArchiveKey), "an enrolled phone holds no archive key")
    }

    // MARK: The sign-in

    func testAnEmptyHolderReadsTheStoredSignInAgain() async throws {
        let secrets = MemorySecretStore()
        let holder = OidcTokenHolder(nil, reload: { secrets.readJSON(OidcTokens.self, .signIn) })
        XCTAssertNil(holder.tokens)
        secrets.writeJSON(
            OidcTokens(accessToken: "later", issuer: "https://id.example.org", clientId: "app"), for: .signIn)
        XCTAssertEqual(holder.tokens?.accessToken, "later", "a process that started too early is not signed out")
    }

    func testAVaultThatRefusesTheSignInLeavesItStoredUntilANewOne() async throws {
        let (secrets, progress) = finishedPhone()
        let setup = model(secrets: secrets, progress: progress)
        await setup.resume()
        await setup.signedOut()
        XCTAssertEqual(setup.step, .server)
        XCTAssertNotNil(secrets.read(.signIn), "the working sign-in stays until a new one replaces it")
        XCTAssertTrue(setup.hasSignIn)
    }

    func testOnlyARefusedRefreshTokenEndsTheSignIn() async throws {
        for (status, body, ends) in [
            (400, #"{"error":"invalid_grant"}"#, true),
            (403, "<html>blocked</html>", false),
            (401, #"{"error":"invalid_client"}"#, false),
            (503, "", false),
        ] {
            let (refresher, store) = refresher(answering: status, body: body)
            let outcome = await refresher.refresh(afterRejectionOf: nil)
            XCTAssertEqual(outcome, ends ? .rejected : .unavailable, "HTTP \(status) \(body)")
            XCTAssertEqual(store.read(.signIn) == nil, ends, "HTTP \(status): the stored sign-in")
        }
    }

    private func refresher(answering status: Int, body: String) -> (TokenRefresher, MemorySecretStore) {
        let store = MemorySecretStore()
        let tokens = OidcTokens(
            accessToken: "old", refreshToken: "refresh", expiresAt: Date().addingTimeInterval(-60),
            issuer: "https://id.example.org", clientId: "app")
        store.writeJSON(tokens, for: .signIn)
        StubProvider.answer = (status, body)
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubProvider.self]
        let holder = OidcTokenHolder(tokens, reload: { store.readJSON(OidcTokens.self, .signIn) })
        return (
            TokenRefresher(
                holder: holder, client: OidcClient(urlSession: URLSession(configuration: configuration)),
                persist: { _ = store.writeJSON($0, for: .signIn) }),
            store
        )
    }

    // MARK: The paste-back

    func testThePasteBackRefusesTheCopyThisScreenMade() async throws {
        let secrets = MemorySecretStore()
        let progress = MemoryProgressStore()
        let clipboard = Clipboard()
        let setup = model(secrets: secrets, progress: progress, ownCopyOnClipboard: { clipboard.ownCopy })
        setup.addressText = "vault.example.org"
        await setup.signIn()
        await setup.chooseCreate()
        guard case .newKey(let key) = setup.archivePhase else { return XCTFail("\(setup.archivePhase)") }

        let fromOwnCopy = await setup.pasteBack(key)
        XCTAssertFalse(fromOwnCopy, "the app's own copy proves nothing was saved")
        XCTAssertEqual(setup.message, SetupModel.ownCopyRefusal)
        XCTAssertFalse(progress.load()?.keyConfirmed ?? true)

        clipboard.ownCopy = false
        let fromPasswordManager = await setup.pasteBack(key)
        XCTAssertTrue(fromPasswordManager)
    }

    func testBackFromANewKeyKeepsItForTheNextCreate() async throws {
        let secrets = MemorySecretStore()
        let setup = model(secrets: secrets, progress: MemoryProgressStore())
        setup.addressText = "vault.example.org"
        await setup.signIn()
        await setup.chooseCreate()
        guard case .newKey(let shown) = setup.archivePhase else { return XCTFail("\(setup.archivePhase)") }

        // The person may have saved it already: Back and Create again show the same key.
        await setup.backToChoice()
        XCTAssertFalse(setup.showsArchiveKey)
        XCTAssertEqual(setup.archivePhase, .choose(found: []))
        await setup.chooseCreate()
        XCTAssertEqual(setup.archivePhase, .newKey(shown))

        // Back from the screen that takes an existing archive's key keeps nothing.
        await setup.backToChoice()
        await setup.chooseExisting(anchor: nil)
        await setup.backToChoice()
        XCTAssertNil(secrets.read(.interimArchiveKey))
    }

    func testAFailedLookForArchivesOffersTryAgainNotCreate() async throws {
        let engine = FakeEngine(script: .fresh, vaultDirectory: directory.appendingPathComponent("vault"))
        engine.failArchiveLookups = 1
        let setup = model(secrets: MemorySecretStore(), progress: MemoryProgressStore(), engine: engine)
        setup.addressText = "vault.example.org"
        await setup.signIn()
        XCTAssertEqual(setup.archivePhase, .lookupFailed)
        XCTAssertNotNil(setup.message)

        await setup.retryLoadingArchives()
        XCTAssertEqual(setup.archivePhase, .choose(found: []))
        XCTAssertNil(setup.message)
    }

    func testAPlainHttpAddressIsAnsweredWithHttps() async throws {
        let setup = model(secrets: MemorySecretStore(), progress: MemoryProgressStore())
        setup.addressText = "http://example.org"
        await setup.signIn()
        XCTAssertEqual(setup.message, "The address has to start with https://.")
        setup.addressText = "vault example"
        await setup.signIn()
        XCTAssertEqual(setup.message, "Type the server's address, such as inkluse.example.org.")
    }

    // MARK: Set up this phone again

    /// An enrolled phone of a fake vault, its run state and the library's memory in its state
    /// directory.
    private func enrolledPhone() async throws -> (
        SetupModel, MemorySecretStore, MemoryProgressStore, FakeEngine, String
    ) {
        let secrets = MemorySecretStore()
        let progress = MemoryProgressStore()
        let engine = FakeEngine(script: .revoked, vaultDirectory: directory.appendingPathComponent("vault"))
        let setup = model(secrets: secrets, progress: progress, engine: engine)
        setup.addressText = "vault.example.org"
        await setup.signIn()
        await setup.chooseCreate()
        guard case .newKey(let key) = setup.archivePhase else {
            XCTFail("\(setup.archivePhase)")
            throw CancellationError()
        }
        await setup.pasteBack(key)
        await setup.enrol()
        XCTAssertTrue(setup.pasteRecoveryKey(FakeEngine.sampleRecoveryKey))
        setup.startFirstImport()
        return (setup, secrets, progress, engine, key)
    }

    private var stateDir: String { directory.appendingPathComponent("state").path }

    private func stateFiles() -> Set<String> {
        Set((try? FileManager.default.contentsOfDirectory(atPath: stateDir)) ?? [])
    }

    func testSettingThePhoneUpAgainNeedsTheYesAndKeepsOnlyTheMemory() async throws {
        let (setup, secrets, _, engine, key) = try await enrolledPhone()
        let oldDevice = try XCTUnwrap(setup.deviceId)
        let runs = RunController(
            engine: engine, secrets: secrets, progress: MemoryProgressStore(), tokens: StaticTokenProvider("token"),
            stateDir: stateDir, software: "Inkluse test", sourceRoot: { "/nonexistent" }, networkIsMetered: { false })
        XCTAssertTrue(runs.startImport(trigger: .foreground))
        let revoked = await runs.waitUntilIdle()
        XCTAssertEqual(revoked?.reason, .revoked)
        XCTAssertTrue(stateFiles().contains(StateDirectory.memoryFile), "the fixture writes the memory")
        XCTAssertTrue(stateFiles().count > 1, "and run state beside it")

        let withoutYes = await setup.startOver(discardRunState: { runs.discardState() })
        XCTAssertFalse(withoutYes, "nothing happens without the yes")
        XCTAssertEqual(secrets.readJSON(StoredDeviceKey.self, .deviceKey)?.id, oldDevice)

        setup.confirmStartOver()
        let went = await setup.startOver(discardRunState: { runs.discardState() })
        XCTAssertTrue(went)
        XCTAssertEqual(
            stateFiles(), [StateDirectory.memoryFile], "the writer, index and run state go; the memory stays")
        XCTAssertNil(secrets.read(.deviceKey), "the revoked device's key is gone")
        XCTAssertNil(secrets.read(.readKey))
        XCTAssertNotNil(secrets.read(.signIn), "the sign-in stays")
        XCTAssertNotNil(secrets.read(.signalBackupKey), "Signal's backup key stays")
        XCTAssertEqual(setup.step, .archive)

        guard case .choose(let found) = setup.archivePhase, let archive = found.first else {
            return XCTFail("\(setup.archivePhase)")
        }
        await setup.chooseExisting(anchor: archive.anchor)
        await setup.pasteExistingKey(key)
        guard case .devices(let state) = setup.archivePhase else { return XCTFail("\(setup.archivePhase)") }
        XCTAssertEqual(setup.otherDevices(in: state), [], "the revoked device is not asked about")
        await setup.enrol()
        let newDevice = try XCTUnwrap(setup.deviceId)
        XCTAssertNotEqual(newDevice, oldDevice, "set up again under a new device key")
        XCTAssertEqual(setup.step, .signal, "Signal's recovery key is kept; the check comes next")
        XCTAssertTrue(stateFiles().contains(StateDirectory.memoryFile))

        XCTAssertTrue(runs.startImport(trigger: .foreground))
        let after = await runs.waitUntilIdle()
        XCTAssertEqual(after?.result, .ok, "the new device imports")
    }

    func testSettingThePhoneUpAgainIntoAnotherArchiveStartsItsMemoryAfresh() async throws {
        let (setup, secrets, _, engine, _) = try await enrolledPhone()
        let runs = RunController(
            engine: engine, secrets: secrets, progress: MemoryProgressStore(), tokens: StaticTokenProvider("token"),
            stateDir: stateDir, software: "Inkluse test", sourceRoot: { "/nonexistent" }, networkIsMetered: { false })
        let memory = (stateDir as NSString).appendingPathComponent(StateDirectory.memoryFile)
        let before = try Data(contentsOf: URL(fileURLWithPath: memory))

        setup.confirmStartOver()
        await setup.startOver(discardRunState: { runs.discardState() })
        await setup.chooseCreate()
        await setup.confirmCreateAnother()
        guard case .newKey(let other) = setup.archivePhase else { return XCTFail("\(setup.archivePhase)") }
        await setup.pasteBack(other)
        await setup.enrol()
        XCTAssertEqual(setup.step, .signal, "the memory of the other archive does not stand in the way")
        let after = try Data(contentsOf: URL(fileURLWithPath: memory))
        XCTAssertNotEqual(after, before, "the memory is the new archive's, not the old one's")
    }

    private final class Clipboard: @unchecked Sendable {
        var ownCopy = true
    }
}

/// Answers every request of a test's URLSession: the provider's discovery document, and the
/// token endpoint with the status and body a test sets.
final class StubProvider: URLProtocol {
    nonisolated(unsafe) static var answer: (Int, String) = (200, "{}")

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let url = request.url!
        let (status, body): (Int, String)
        if url.path.hasSuffix("openid-configuration") {
            status = 200
            body =
                #"{"issuer":"https://id.example.org","authorization_endpoint":"https://id.example.org/authorize","token_endpoint":"https://id.example.org/token"}"#
        } else {
            (status, body) = Self.answer
        }
        let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}
