import Foundation
import XCTest

@testable import InkluseKit

@MainActor
final class RunControllerTests: XCTestCase {
    private var engine: FakeEngine!

    private func controller(
        script: FakeScript, steppedChecks: Bool = false, progress: SetupProgress? = nil
    ) -> (RunController, MemorySecretStore) {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let engine = FakeEngine(script: script, vaultDirectory: directory.appendingPathComponent("vault"))
        if steppedChecks { engine.checkGate.arm() }
        self.engine = engine
        let secrets = MemorySecretStore()
        let tokens = StaticTokenProvider("token")
        let key = engine.newArchiveKey()
        let device = engine.newDevice()
        let enrolled = try! engine.enrol(
            EnrolRequest(
                vaultURL: "https://vault.example.org", archiveKey: key, deviceSecret: device.deviceSecret,
                stateDir: directory.path, others: []),
            tokens: tokens)
        secrets.writeString(enrolled.readKey, for: .readKey)
        secrets.writeJSON(StoredDeviceKey(secret: device.deviceSecret, id: device.deviceId), for: .deviceKey)
        secrets.write(try! engine.signalBackupKey(recoveryKey: FakeEngine.sampleRecoveryKey), for: .signalBackupKey)
        let runs = RunController(
            engine: engine, secrets: secrets, progress: MemoryProgressStore(progress), tokens: tokens,
            stateDir: directory.appendingPathComponent("state").path, software: "Inkluse test",
            sourceRoot: { "/nonexistent" },
            networkIsMetered: { false })
        return (runs, secrets)
    }

    func testCancellingAnImportEndsItWithACheckpointAndFreesTheController() async throws {
        var script = FakeScript.existing
        script.runSteps = 400
        script.stepSeconds = 0.02
        let (runs, _) = controller(script: script)

        XCTAssertTrue(runs.startImport(trigger: .foreground))
        XCTAssertFalse(runs.startImport(trigger: .nightly), "a second run never starts beside the first")
        for _ in 0..<200 {
            if case .importing(_, .some) = runs.activity { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        guard case .importing(_, .some) = runs.activity else { return XCTFail("no progress reached the controller") }

        runs.cancel()
        let outcome = await runs.waitUntilIdle()
        XCTAssertEqual(outcome?.result, .cancelled)
        XCTAssertEqual(runs.activity, .idle)
        XCTAssertNotNil(runs.status.phoneClock, "a cancelled run still closes with a checkpoint")
        XCTAssertLessThan(try XCTUnwrap(runs.lastCancelSeconds), 2)
        XCTAssertTrue(runs.startImport(trigger: .foreground), "the next tap continues")
        runs.cancel()
        _ = await runs.waitUntilIdle()
    }

    func testAnImportUnderWayIsSaidAsStoppedUntilItCloses() async throws {
        // An app ended before the run closes opens on this status: what the notifications and the
        // nightly task are planned from at the run's start.
        var script = FakeScript.existing
        script.runSteps = 400
        script.stepSeconds = 0.02
        let (runs, _) = controller(script: script)
        var started: [RunController.Trigger] = []
        runs.onImportStarted = { started.append($0) }

        XCTAssertTrue(runs.startImport(trigger: .foreground))
        for _ in 0..<200 where started.isEmpty { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(started, [.foreground])
        XCTAssertEqual(runs.status.lastResult, .cancelled)
        XCTAssertNotNil(runs.status.notify.notRunningAt)

        runs.cancel()
        _ = await runs.waitUntilIdle()
        XCTAssertEqual(started, [.foreground], "once per run")
    }

    func testChecksFollowSignalFromNoBackupToTheFirstLookAndUploadNothing() async throws {
        let (runs, _) = controller(script: .fresh)
        var lines: [SignalLine] = []
        for _ in 0..<3 {
            let checked = await runs.check()
            let outcome = try XCTUnwrap(checked)
            lines.append(SignalLine.from(outcome))
        }
        XCTAssertEqual(lines[0], .waitingForFirstBackup)
        XCTAssertEqual(lines[1], .stillWriting)
        guard case .firstLook = lines[2] else { return XCTFail("\(lines[2])") }
        XCTAssertNil(runs.status.phoneClock, "a check writes no checkpoint")
    }

    func testSteppedChecksRunOneAtATimeAndInOrder() async throws {
        let (runs, _) = controller(script: .fresh, steppedChecks: true)
        var reasons: [RunReason?] = []
        for _ in 0..<3 {
            let pending = Task { await runs.check() }
            if reasons.isEmpty {
                try await Task.sleep(for: .milliseconds(200))
                XCTAssertNil(runs.lastOutcome, "a stepped check waits for its release")
            }
            engine.checkGate.release()
            let outcome = await pending.value
            reasons.append(try XCTUnwrap(outcome).reason)
        }
        XCTAssertEqual(reasons, [.noBackup, .signalStillWriting, nil])
    }

    func testASteppedImportStaysActiveUntilReleasedOrCancelled() async throws {
        var script = FakeScript.existing
        script.runSteps = 10
        script.stepSeconds = 0
        let (runs, _) = controller(script: script, steppedChecks: true)

        XCTAssertTrue(runs.startImport(trigger: .foreground))
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertTrue(runs.isImporting, "the run waits to be released")
        engine.checkGate.releaseImport()
        let finished = await runs.waitUntilIdle()
        XCTAssertEqual(finished?.result, .ok)

        XCTAssertTrue(runs.startImport(trigger: .foreground))
        try await Task.sleep(for: .milliseconds(300))
        runs.cancel()
        let cancelled = await runs.waitUntilIdle()
        XCTAssertEqual(cancelled?.result, .cancelled, "a cancel reaches a run that is held")
    }

    func testABreakerNeedsThePersonAndImportAnywayGetsPastIt() async throws {
        var script = FakeScript.breaker
        script.stepSeconds = 0
        let (runs, _) = controller(script: script)
        runs.startImport(trigger: .nightly)
        _ = await runs.waitUntilIdle()
        XCTAssertNil(
            runs.status.notify.needsYou, "a breaker compares with what is archived: nothing on the first import")
        runs.startImport(trigger: .nightly)
        _ = await runs.waitUntilIdle()
        XCTAssertEqual(runs.status.notify.needsYou, .breaker)
        let screen = StatusScreen.make(
            status: runs.status, lastOutcome: runs.lastOutcome, signalBackupBytes: nil, now: Date(), calendar: .current)
        XCTAssertEqual(screen.buttons, [.shareDiagnostic, .importAnyway])
        XCTAssertNotNil(runs.diagnostic, "Share diagnostic has something to share")

        runs.startImport(trigger: .foreground, pastBreaker: true)
        let outcome = await runs.waitUntilIdle()
        XCTAssertEqual(outcome?.result, .ok)
        XCTAssertNil(runs.status.notify.needsYou)
    }

    func testTheFakePlaysTheReasonsThatNeedThePersonAndTheNextRunEndsThemWhereItCan() async throws {
        let expected: [(FakeScript, RunReason, LocalStatus.SourceStale)] = [
            (.framesLeftOut, .framesLeftOut, .noNewBackup),
            (.vaultRefused, .vaultRefused, .noNewBackup),
            (.budgetTooShort, .budgetTooShort, .importBehind),
        ]
        for (base, reason, stale) in expected {
            var script = base
            script.stepSeconds = 0
            let (runs, _) = controller(script: script)
            runs.startImport(trigger: .nightly)
            _ = await runs.waitUntilIdle()
            XCTAssertEqual(runs.status.notify.needsYou, reason, script.name)
            XCTAssertEqual(runs.status.notify.sourceStale, stale, script.name)
            let since = runs.status.notify.needsYouAt
            XCTAssertNotNil(since, "\(script.name): a state only the person can end stands since a time")

            runs.startImport(trigger: .foreground)
            _ = await runs.waitUntilIdle()
            XCTAssertEqual(
                runs.status.notify.needsYou, reason == .framesLeftOut ? .framesLeftOut : nil,
                "\(script.name): left-out messages stay until an update reads them; the others end")
            XCTAssertEqual(
                runs.status.notify.needsYouAt, reason == .framesLeftOut ? since : nil,
                "\(script.name): a state that goes on keeps the time it began")
        }
    }

    func testAFullArchiveIsSaidWithItsNumbersAndTheNextImportAfterRoomWasMadeEndsIt() async throws {
        var script = FakeScript.archiveFull
        script.stepSeconds = 0
        let (runs, _) = controller(script: script)
        runs.startImport(trigger: .nightly)
        _ = await runs.waitUntilIdle()
        XCTAssertEqual(runs.status.reason, .archiveFull)
        XCTAssertEqual(runs.status.notify.needsYou, .archiveFull, "it notifies")
        XCTAssertEqual(runs.status.archiveFull?.code, "quota_exceeded")
        XCTAssertNotNil(runs.status.archiveFull?.room)

        runs.startImport(trigger: .foreground)
        _ = await runs.waitUntilIdle()
        XCTAssertNil(runs.status.reason)
        XCTAssertNil(runs.status.archiveFull)
        XCTAssertNil(runs.status.notify.needsYou)
    }

    private var setUpPhone: SetupProgress {
        var progress = SetupProgress()
        progress.enrolled = .init(anchor: "a", deviceId: "d", directoryVersion: 1, generation: 1)
        progress.firstImportStarted = true
        return progress
    }

    func testAKeyGoneFromTheKeychainStartsNoRunAndIsSaidAndNotified() async throws {
        var script = FakeScript.existing
        script.stepSeconds = 0
        let (runs, secrets) = controller(script: script, progress: setUpPhone)
        var ended: [RunOutcome] = []
        runs.onRunEnded = { outcome, _ in ended.append(outcome) }
        secrets.write(nil, for: .readKey)

        XCTAssertFalse(runs.startImport(trigger: .nightly))
        XCTAssertEqual(runs.status.reason, .invalidKey)
        XCTAssertEqual(runs.status.notify.needsYou, .invalidKey, "the person hears of it")
        XCTAssertTrue(runs.diagnostic?.contains("no read key in the keychain") ?? false, runs.diagnostic ?? "")
        XCTAssertEqual(ended.map(\.reason), [.invalidKey], "notifications follow as after a run")
    }

    /// A keychain that refuses every read, as before the first unlock after a restart.
    private final class Locked: SecretStore, @unchecked Sendable {
        func fetch(_ item: SecretItem) -> Stored<Data> { .unreadable }
        func write(_ data: Data?, for item: SecretItem) -> Bool { false }
    }

    func testAKeychainThatCannotBeReadNowStartsNoRunAndRemembersNothing() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let engine = FakeEngine(script: .existing, vaultDirectory: directory)
        let runs = RunController(
            engine: engine, secrets: Locked(), progress: MemoryProgressStore(setUpPhone),
            tokens: StaticTokenProvider("token"), stateDir: directory.appendingPathComponent("state").path,
            software: "Inkluse test", sourceRoot: { "/nonexistent" }, networkIsMetered: { false })
        XCTAssertFalse(runs.startImport(trigger: .nightly))
        runs.refreshStatus()
        XCTAssertNil(runs.status.reason, "a locked keychain is a moment, not a lost key")
        XCTAssertNil(runs.status.notify.needsYou)
    }

    func testAPhoneNotSetUpRemembersNothingForItsMissingKeys() async throws {
        let (runs, secrets) = controller(script: .existing)
        secrets.write(nil, for: .readKey)
        XCTAssertFalse(runs.startImport(trigger: .foreground))
        XCTAssertNil(runs.status.reason)
    }
}
