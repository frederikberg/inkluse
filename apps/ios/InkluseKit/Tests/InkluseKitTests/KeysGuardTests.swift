import Foundation
import XCTest

@testable import InkluseKit

/// The owner acts on the Keys screen and the Signal step's live line: what each guard keeps from
/// happening.
@MainActor
final class KeysGuardTests: XCTestCase {
    /// An enrolled phone of a fake vault whose archive has one other, watched device.
    private struct Phone {
        let engine: FakeEngine
        let secrets: MemorySecretStore
        let progress: MemoryProgressStore
        let stateDir: String
        let otherDevice: ArchiveDevice

        func archive() throws -> ArchiveState {
            try engine.look(
                vaultURL: "https://vault.example.org", archiveKey: FakeEngine.existingArchiveKey,
                tokens: StaticTokenProvider("token"))
        }

        @MainActor func keys(
            authenticate: @escaping @Sendable (String) async -> Bool = { _ in true },
            runActive: @escaping @MainActor () -> Bool = { false }
        ) -> KeysModel {
            KeysModel(
                engine: engine, secrets: secrets, progress: progress, tokens: StaticTokenProvider("token"),
                stateDir: stateDir, authenticate: authenticate, runActive: runActive)
        }
    }

    private func phone() throws -> Phone {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let engine = FakeEngine(script: .existing, vaultDirectory: directory.appendingPathComponent("vault"))
        let tokens = StaticTokenProvider("token")
        let device = engine.newDevice()
        let stateDir = directory.appendingPathComponent("state").path
        let enrolled = try engine.enrol(
            EnrolRequest(
                vaultURL: "https://vault.example.org", archiveKey: FakeEngine.existingArchiveKey,
                deviceSecret: device.deviceSecret, stateDir: stateDir, others: []),
            tokens: tokens)
        let secrets = MemorySecretStore()
        secrets.writeString(enrolled.readKey, for: .readKey)
        secrets.writeJSON(StoredDeviceKey(secret: device.deviceSecret, id: device.deviceId), for: .deviceKey)
        var progress = SetupProgress()
        progress.vaultURL = "https://vault.example.org"
        progress.enrolled = .init(
            anchor: try engine.parseArchiveKey(FakeEngine.existingArchiveKey).anchor, deviceId: device.deviceId,
            directoryVersion: enrolled.directoryVersion, generation: enrolled.generation)
        progress.firstImportStarted = true
        let state = try engine.look(
            vaultURL: "https://vault.example.org", archiveKey: FakeEngine.existingArchiveKey, tokens: tokens)
        let other = try XCTUnwrap(state.devices.first { $0.id != device.deviceId })
        return Phone(
            engine: engine, secrets: secrets, progress: MemoryProgressStore(progress), stateDir: stateDir,
            otherDevice: other)
    }

    func testAnOwnerActRefusesTheKeyOfAnotherArchive() async throws {
        let phone = try phone()
        let keys = phone.keys()
        // The other archive exists on the vault, and the sign-in may act on it.
        let tokens = StaticTokenProvider("token")
        _ = try phone.engine.enrol(
            EnrolRequest(
                vaultURL: "https://vault.example.org", archiveKey: FakeEngine.foreignArchiveKey,
                deviceSecret: phone.engine.newDevice().deviceSecret, stateDir: phone.stateDir + "-other", others: []),
            tokens: tokens)
        func foreign() throws -> ArchiveState {
            try phone.engine.look(
                vaultURL: "https://vault.example.org", archiveKey: FakeEngine.foreignArchiveKey, tokens: tokens)
        }
        let before = try foreign().generation
        let readKey = phone.secrets.readString(.readKey)

        let accepted = await keys.newReadKey(archiveKey: FakeEngine.foreignArchiveKey)
        XCTAssertFalse(accepted)
        XCTAssertEqual(keys.message, "This key belongs to another archive.")
        XCTAssertEqual(try foreign().generation, before, "the other archive was not rotated")
        XCTAssertEqual(phone.secrets.readString(.readKey), readKey, "and no read key of it stored here")
    }

    func testTheReadKeyIsShownOnlyAfterDeviceAuthentication() async throws {
        let phone = try phone()
        let refused = phone.keys(authenticate: { _ in false })
        await refused.revealReadKey()
        XCTAssertNil(refused.revealedReadKey)

        let granted = phone.keys()
        await granted.revealReadKey()
        XCTAssertEqual(granted.revealedReadKey, phone.secrets.readString(.readKey))
    }

    func testANewKeyGenerationWaitsWhileARunIsActive() async throws {
        let phone = try phone()
        let keys = phone.keys(runActive: { true })
        XCTAssertFalse(keys.offersNewGeneration)
        let before = try phone.archive().generation

        let accepted = await keys.newReadKey(archiveKey: FakeEngine.existingArchiveKey)
        XCTAssertFalse(accepted)
        XCTAssertEqual(keys.message, KeysModel.waitForRun)
        await keys.loadDevices(archiveKey: FakeEngine.existingArchiveKey)
        keys.propose(device: phone.otherDevice, action: .revoke)
        XCTAssertNil(keys.pendingAnswer, "Lost or stolen waits too")
        XCTAssertEqual(try phone.archive().generation, before, "the running import is not ended as rotated")
    }

    func testAnAnswerAboutAnotherDeviceIsAskedBeforeItIsSigned() async throws {
        let phone = try phone()
        let keys = phone.keys()
        await keys.loadDevices(archiveKey: FakeEngine.existingArchiveKey)

        keys.propose(device: phone.otherDevice, action: .stopWatching)
        XCTAssertEqual(
            try phone.archive().devices.first { $0.id == phone.otherDevice.id }?.watched, true, "nothing signed yet")
        let pending = try XCTUnwrap(keys.pendingAnswer)
        XCTAssertFalse(pending.question.isEmpty)

        await keys.confirmAnswer(pending)
        XCTAssertEqual(try phone.archive().devices.first { $0.id == phone.otherDevice.id }?.watched, false)
    }

    func testARevocationGivesThisPhoneTheNewReadKey() async throws {
        let phone = try phone()
        let keys = phone.keys()
        let oldReadKey = phone.secrets.readString(.readKey)
        await keys.loadDevices(archiveKey: FakeEngine.existingArchiveKey)
        keys.propose(device: phone.otherDevice, action: .revoke)
        await keys.confirmAnswer(try XCTUnwrap(keys.pendingAnswer))

        let generation = try phone.archive().generation
        XCTAssertNotEqual(phone.secrets.readString(.readKey), oldReadKey, "the old read key cannot seal for it")
        XCTAssertEqual(FakeEngine.parseReadKey(phone.secrets.readString(.readKey) ?? "")?.generation, generation)
        XCTAssertEqual(phone.progress.load()?.enrolled?.generation, generation)
    }

    func testLeavingKeysOrTheFrontForgetsTheKeysItHeld() async throws {
        let phone = try phone()
        for leave in [{ (k: KeysModel) in k.leave() }, { (k: KeysModel) in k.appLeftFront() }] {
            let keys = phone.keys()
            await keys.revealReadKey()
            await keys.loadDevices(archiveKey: FakeEngine.existingArchiveKey)
            XCTAssertNotNil(keys.revealedReadKey)
            leave(keys)

            XCTAssertNil(keys.revealedReadKey, "the read key is no longer shown")
            XCTAssertNil(keys.devices)
            keys.propose(device: phone.otherDevice, action: .revoke)
            XCTAssertNil(keys.pendingAnswer, "nothing can be signed without pasting the archive key again")
        }
    }

    // MARK: The Signal step

    /// Checks answered from a list; the last answer repeats.
    private final class Checks: @unchecked Sendable {
        var answers: [RunOutcome]
        var count = 0
        init(_ answers: [RunOutcome]) { self.answers = answers }

        @MainActor func next() -> RunOutcome? {
            count += 1
            return answers.count > 1 ? answers.removeFirst() : answers.first
        }
    }

    private func outcome(_ result: RunResult, _ reason: RunReason?, diagnostic: String? = nil) -> RunOutcome {
        RunOutcome(result: result, reason: reason, report: RunReport(), diagnostic: diagnostic)
    }

    func testAFailedCheckIsNotRepeatedAndOffersAnotherKeyAndItsDiagnostic() async throws {
        let checks = Checks([
            outcome(.waiting, .noBackup), outcome(.waiting, .signalStillWriting),
            outcome(.failed, .unreadableBackup, diagnostic: "step: frame rule"),
        ])
        let step = SignalStep(check: { checks.next() }, pause: { try await Task.sleep(for: .milliseconds(5)) })

        await watchBriefly(step)
        XCTAssertEqual(checks.count, 3, "waiting is checked again, a failure is not")
        XCTAssertTrue(step.stoppedOnFailure)
        XCTAssertEqual(step.diagnostic, "step: frame rule")
        XCTAssertTrue(step.offersAnotherRecoveryKey)

        step.again()
        checks.answers = [outcome(.ok, nil)]
        await watchBriefly(step)
        XCTAssertEqual(checks.count, 4, "Check again checks once more")
    }

    /// Lets a watch run for three seconds at most: one that would go on checking for ever is ended
    /// and shows as too many checks.
    private func watchBriefly(_ step: SignalStep) async {
        let watch = Task { await step.watch() }
        let deadline = Date().addingTimeInterval(3)
        while Date() < deadline {
            try? await Task.sleep(for: .milliseconds(20))
        }
        watch.cancel()
        await watch.value
    }

    func testAWrongRecoveryKeyCanBeReplacedOnTheSignalStep() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let engine = FakeEngine(script: .wrongKey, vaultDirectory: directory.appendingPathComponent("vault"))
        let key = engine.newArchiveKey()
        let device = engine.newDevice()
        let enrolled = try engine.enrol(
            EnrolRequest(
                vaultURL: "https://vault.example.org", archiveKey: key, deviceSecret: device.deviceSecret,
                stateDir: directory.path, others: []),
            tokens: StaticTokenProvider("token"))
        let secrets = MemorySecretStore()
        secrets.writeString(enrolled.readKey, for: .readKey)
        secrets.writeJSON(StoredDeviceKey(secret: device.deviceSecret, id: device.deviceId), for: .deviceKey)
        let runs = RunController(
            engine: engine, secrets: secrets, progress: MemoryProgressStore(), tokens: StaticTokenProvider("token"),
            stateDir: directory.appendingPathComponent("state").path, software: "Inkluse test",
            sourceRoot: { "/nonexistent" }, networkIsMetered: { false })
        let setup = SetupModel(
            environment: SetupEnvironment(
                engine: engine, secrets: secrets, progress: MemoryProgressStore(), tokens: StaticTokenProvider("token"),
                tokenHolder: OidcTokenHolder(nil), stateDir: directory.path, signIn: { _ in nil }))
        let step = SignalStep(check: { await runs.check() }, pause: { try await Task.sleep(for: .milliseconds(5)) })

        XCTAssertTrue(setup.pasteRecoveryKey(FakeEngine.sampleRecoveryKey))
        await watchBriefly(step)
        XCTAssertEqual(step.line, .failed(reason: .wrongSignalKey, diagnostic: nil))
        XCTAssertTrue(step.offersAnotherRecoveryKey, "the wrong key is no dead end")
        XCTAssertFalse(step.text.contains("Keys"), "and the step does not send the person to a screen not there yet")

        XCTAssertTrue(setup.pasteRecoveryKey(String(repeating: "efgh", count: 16)))
        step.again()
        await watchBriefly(step)
        guard case .firstLook = step.line else { return XCTFail("\(String(describing: step.line))") }
        XCTAssertFalse(step.offersAnotherRecoveryKey)
    }
}
