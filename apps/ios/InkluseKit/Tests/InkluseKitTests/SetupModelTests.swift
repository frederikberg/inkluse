import Foundation
import XCTest

@testable import InkluseKit

/// Setup against the fake engine: what must hold however the app is ended and started again.
///
/// Every method is `async`: a `@MainActor` test class with a synchronous method crashes the Linux
/// test runner.
@MainActor
final class SetupModelTests: XCTestCase {
    /// One phone: its Keychain, its files and the vault it talks to, all surviving a restart.
    @MainActor
    final class Phone {
        let secrets = MemorySecretStore()
        let progress = MemoryProgressStore()
        let holder = OidcTokenHolder(nil)
        let directory: URL
        let engine: FakeEngine

        init(script: FakeScript, vault: URL? = nil) {
            directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            engine = FakeEngine(script: script, vaultDirectory: vault ?? directory.appendingPathComponent("vault"))
        }

        /// A fresh start of the app on this phone.
        func start() async -> SetupModel {
            let holder = self.holder
            let model = SetupModel(
                environment: SetupEnvironment(
                    engine: engine, secrets: secrets, progress: progress,
                    tokens: BlockingTokenProvider { _ in
                        guard let token = holder.tokens?.accessToken else { throw EngineError.signedOut }
                        return token
                    },
                    tokenHolder: holder, stateDir: directory.appendingPathComponent("state").path,
                    signIn: { _ in
                        SignInResult(
                            tokens: OidcTokens(accessToken: "token", issuer: "https://id.example.org", clientId: "app"),
                            signedInAt: Date(), signInDays: 180)
                    }
                ))
            await model.resume()
            return model
        }

        func archives() throws -> [ArchiveSummary] {
            try engine.myArchives(vaultURL: "https://vault.example.org", tokens: StaticTokenProvider("token"))
        }

        func archive(key: String) throws -> ArchiveState {
            try engine.look(
                vaultURL: "https://vault.example.org", archiveKey: key, tokens: StaticTokenProvider("token"))
        }
    }

    private func signIn(_ model: SetupModel) async {
        model.addressText = "vault.example.org"
        await model.signIn()
    }

    private func newKey(_ model: SetupModel) -> String? {
        if case .newKey(let key) = model.archivePhase { return key }
        return nil
    }

    func testEndingTheAppAfterEveryStepReachesOneArchiveWithOneDeviceAndOneKey() async throws {
        let phone = Phone(script: .fresh)

        var model = await phone.start()
        XCTAssertEqual(model.step, .server)
        await signIn(model)

        model = await phone.start()
        XCTAssertEqual(model.archivePhase, .choose(found: []))
        await model.chooseCreate()
        let key = try XCTUnwrap(newKey(model))

        model = await phone.start()
        XCTAssertEqual(newKey(model), key, "a restart shows the same archive key")
        let accepted = await model.pasteBack(key)
        XCTAssertTrue(accepted)
        guard case .devices = model.archivePhase else { return XCTFail("not before signing: \(model.archivePhase)") }

        model = await phone.start()
        guard case .devices = model.archivePhase else { return XCTFail("restart lost the confirmed key") }
        await model.enrol()

        model = await phone.start()
        XCTAssertEqual(model.step, .signal)
        XCTAssertNil(phone.secrets.read(.interimArchiveKey), "the archive key is forgotten after setup")
        XCTAssertNotNil(phone.secrets.read(.readKey))

        let archives = try phone.archives()
        XCTAssertEqual(archives.count, 1)
        let state = try phone.archive(key: key)
        XCTAssertEqual(state.devices.map(\.id), [model.deviceId].compactMap { $0 })
        XCTAssertEqual(model.progress.enrolled?.anchor, archives.first?.anchor)
    }

    func testAWrongPasteBackCreatesNothing() async throws {
        let phone = Phone(script: .fresh)
        var model = await phone.start()
        await signIn(model)
        await model.chooseCreate()
        let key = try XCTUnwrap(newKey(model))

        let accepted = await model.pasteBack(key.replacingOccurrences(of: "a", with: "b") + "0")
        XCTAssertFalse(accepted)
        XCTAssertNotNil(model.message)
        XCTAssertEqual(newKey(model), key)

        model = await phone.start()
        XCTAssertEqual(newKey(model), key, "a refused paste-back leaves setup where it was")
        XCTAssertEqual(try phone.archives().count, 0)
    }

    /// The app ended after the vault enrolled it but before it stored that: setup repeats the
    /// enrolment, which must change nothing.
    func testEnrollingAgainAfterAnInterruptedEnrolmentChangesNothing() async throws {
        let phone = Phone(script: .fresh)
        let model = await phone.start()
        await signIn(model)
        await model.chooseCreate()
        let key = try XCTUnwrap(newKey(model))
        await model.pasteBack(key)
        let beforeEnrol = phone.progress.load()
        await model.enrol()
        let first = try phone.archive(key: key)

        phone.progress.save(beforeEnrol)
        phone.secrets.writeString(key, for: .interimArchiveKey)
        phone.secrets.write(nil, for: .readKey)
        let again = await phone.start()
        guard case .devices = again.archivePhase else { return XCTFail("did not resume before signing") }
        await again.enrol()

        let second = try phone.archive(key: key)
        XCTAssertEqual(again.step, .signal)
        XCTAssertEqual(second.directoryVersion, first.directoryVersion)
        XCTAssertEqual(second.devices.count, 1)
    }

    /// The app was deleted and installed again: its Keychain items outlived its files. Setup
    /// starts over, and the device it was before stops being watched without a question.
    func testAReinstalledAppEnrolsAgainAndStopsWatchingItsOldDevice() async throws {
        let phone = Phone(script: .fresh)
        var model = await phone.start()
        await signIn(model)
        await model.chooseCreate()
        let key = try XCTUnwrap(newKey(model))
        await model.pasteBack(key)
        await model.enrol()
        let oldDevice = try XCTUnwrap(model.deviceId)

        phone.progress.save(nil)
        model = await phone.start()
        XCTAssertEqual(model.step, .server)
        XCTAssertNil(phone.secrets.read(.readKey), "the old items are wiped")
        XCTAssertEqual(model.progress.previousDeviceId, oldDevice)

        await signIn(model)
        guard case .choose(let found) = model.archivePhase, let archive = found.first else {
            return XCTFail("the archive was not found: \(model.archivePhase)")
        }
        await model.chooseExisting(anchor: archive.anchor)
        await model.pasteExistingKey(key)
        guard case .devices(let state) = model.archivePhase else { return XCTFail("\(model.archivePhase)") }
        XCTAssertEqual(model.otherDevices(in: state), [], "the old device is not asked about")
        await model.enrol()

        let devices = try phone.archive(key: key).devices
        XCTAssertEqual(devices.count, 2)
        XCTAssertEqual(devices.first { $0.id == oldDevice }?.watched, false)
        XCTAssertEqual(devices.first { $0.id == model.deviceId }?.watched, true)
    }

    /// A phone-to-phone transfer carries the files but not the device-bound items: setup starts
    /// over from the sign-in.
    func testStateWithoutKeysStartsOver() async throws {
        let phone = Phone(script: .fresh)
        var model = await phone.start()
        await signIn(model)
        await model.chooseCreate()
        await model.pasteBack(try XCTUnwrap(newKey(model)))
        await model.enrol()

        phone.secrets.wipeAll()
        model = await phone.start()
        XCTAssertEqual(model.step, .server)
        XCTAssertNil(model.progress.enrolled)
    }

    func testASignInWithAnArchiveIsLedToPasteItsKey() async throws {
        let phone = Phone(script: .existing)
        let model = await phone.start()
        await signIn(model)
        guard case .choose(let found) = model.archivePhase, let archive = found.first else {
            return XCTFail("\(model.archivePhase)")
        }

        await model.chooseCreate()
        XCTAssertEqual(model.archivePhase, .confirmAnother(existing: archive), "another archive needs a second yes")

        await model.cancelCreateAnother()
        await model.chooseExisting(anchor: archive.anchor)
        let foreign = await model.pasteExistingKey(FakeEngine.foreignArchiveKey)
        XCTAssertFalse(foreign)
        XCTAssertEqual(model.message, "This key belongs to another archive.")

        let accepted = await model.pasteExistingKey(FakeEngine.existingArchiveKey)
        XCTAssertTrue(accepted)
        guard case .devices(let state) = model.archivePhase else { return XCTFail("\(model.archivePhase)") }
        XCTAssertEqual(state.summaryLine, "device list version 7, key generation 2, 1 device")
        let other = try XCTUnwrap(model.otherDevices(in: state).first)
        XCTAssertFalse(model.canEnrol(state), "every other device needs an answer first")

        model.answers[other.id] = .notInUse
        await model.enrol()
        XCTAssertEqual(model.step, .signal)
        let after = try phone.archive(key: FakeEngine.existingArchiveKey)
        XCTAssertEqual(after.devices.first { $0.id == other.id }?.watched, false)
        XCTAssertEqual(after.generation, 2, "not in use any more starts no new generation")
    }

    func testEveryCompletedStepPlansTheReminderFromItUntilStartImport() async throws {
        let phone = Phone(script: .fresh)
        let model = await phone.start()
        var done: [SetupModel.StepDone] = []
        model.onStepDone = { done.append($0) }
        XCTAssertNil(model.progress.unfinishedSince, "nothing to remind of before a sign-in")

        await signIn(model)
        let signedIn = try XCTUnwrap(model.progress.signedInAt)
        XCTAssertEqual(model.progress.unfinishedSince, signedIn)
        await model.chooseCreate()
        let key = try XCTUnwrap(newKey(model))
        await model.pasteBack(key)
        await model.enrol()
        let enrolled = try XCTUnwrap(model.progress.unfinishedSince)
        XCTAssertGreaterThanOrEqual(enrolled, signedIn)
        XCTAssertTrue(model.pasteRecoveryKey(FakeEngine.sampleRecoveryKey))
        model.signalFolderInUse()
        model.signalFolderInUse()
        XCTAssertEqual(done, [.signIn, .archive, .recoveryKey, .signalFolder], "each step once, the folder too")
        XCTAssertNotNil(model.progress.unfinishedSince)

        model.startFirstImport()
        XCTAssertEqual(done.last, .startImport)
        XCTAssertNil(model.progress.unfinishedSince, "Start import ends the reminder")
        let restarted = await phone.start()
        XCTAssertNil(restarted.progress.unfinishedSince, "and a restart keeps it ended")
    }

    func testAServerThatWantsAnInviteCodeCreatesTheArchiveWithIt() async throws {
        let phone = Phone(script: .invite)
        let model = await phone.start()
        await signIn(model)
        await model.chooseCreate()
        let key = try XCTUnwrap(newKey(model))
        await model.pasteBack(key)
        guard case .devices(let state) = model.archivePhase, !state.exists else {
            return XCTFail("not before creating: \(model.archivePhase)")
        }

        await model.enrol()
        XCTAssertEqual(model.step, .archive, "no archive without the code")
        XCTAssertTrue(model.message?.hasPrefix("This server creates an archive only with an invite code") ?? false)

        model.inviteCode = "inv-0000-0000"
        await model.enrol()
        XCTAssertEqual(model.step, .archive)
        XCTAssertTrue(model.message?.hasPrefix("The server did not take this invite code") ?? false)

        model.inviteCode = " \(FakeScript.sampleInviteCode)\n"
        await model.enrol()
        XCTAssertEqual(model.step, .signal, "the code typed, with the blanks a paste brings, creates it")
        XCTAssertEqual(try phone.archives().count, 1)
        XCTAssertEqual(model.inviteCode, "", "the code is spent with the creation")
    }
}
