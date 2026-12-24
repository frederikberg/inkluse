import Foundation
import XCTest

@testable import InkluseKit

/// The fake engine's screens are photographed for the documentation, so its numbers must describe
/// one phone: what each run leaves follows from the first look and from what earlier runs archived.
@MainActor
final class FakeNumbersTests: XCTestCase {
    private var root: URL!

    private func phone(_ base: FakeScript, metered: Bool = false) -> RunController {
        var script = base
        script.stepSeconds = 0
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        root = directory.appendingPathComponent("SignalBackups")
        let engine = FakeEngine(script: script, vaultDirectory: directory.appendingPathComponent("vault"))
        let secrets = MemorySecretStore()
        let tokens = StaticTokenProvider("token")
        let device = engine.newDevice()
        let enrolled = try! engine.enrol(
            EnrolRequest(
                vaultURL: "https://vault.example.org", archiveKey: engine.newArchiveKey(),
                deviceSecret: device.deviceSecret, stateDir: directory.path, others: []),
            tokens: tokens)
        secrets.writeString(enrolled.readKey, for: .readKey)
        secrets.writeJSON(StoredDeviceKey(secret: device.deviceSecret, id: device.deviceId), for: .deviceKey)
        secrets.write(try! engine.signalBackupKey(recoveryKey: FakeEngine.sampleRecoveryKey), for: .signalBackupKey)
        let source = root.path
        return RunController(
            engine: engine, secrets: secrets, progress: MemoryProgressStore(nil), tokens: tokens,
            stateDir: directory.appendingPathComponent("state").path, software: "Inkluse test",
            sourceRoot: { source }, networkIsMetered: { metered })
    }

    private func importOnce(_ runs: RunController, pastBreaker: Bool = false) async {
        runs.startImport(trigger: .foreground, pastBreaker: pastBreaker)
        _ = await runs.waitUntilIdle()
    }

    private let look = FakeImporter.sampleFirstLook(now: Date())

    func testTheFirstLookDescribesOneBackup() {
        XCTAssertLessThan(look.attachmentsMissing, look.attachments)
        XCTAssertLessThan(
            FakeImporter.mediaOnPhoneBytes, look.attachmentBytes, "missing attachments are not on the phone")
        XCTAssertGreaterThan(
            look.signalBackupBytes, FakeImporter.mediaOnPhoneBytes, "the backup holds what is on the phone")
        XCTAssertGreaterThanOrEqual(
            look.archiveRoom!.quotaBytes - look.archiveRoom!.usedBytes, look.attachmentBytes,
            "a first look not meant to be short has room for the attachments")
        let short = FakeImporter.sampleFirstLook(now: Date(), roomShort: true).archiveRoom!
        XCTAssertLessThan(short.quotaBytes - short.usedBytes, look.attachmentBytes)
    }

    func testSignalsFolderTakesWhatTheFirstLookSays() async throws {
        let runs = phone(.fresh)
        var sizes: [UInt64] = []
        for _ in 0..<3 {
            _ = await runs.check()
            let file = root.appendingPathComponent(FakeImporter.signalBackupFile)
            sizes.append((try? FileManager.default.attributesOfItem(atPath: file.path)[.size] as? UInt64) ?? 0)
        }
        XCTAssertEqual(sizes[0], 0, "no backup, no file")
        XCTAssertGreaterThan(sizes[1], 0, "Signal writing has written part of it")
        XCTAssertLessThan(sizes[1], look.signalBackupBytes)
        XCTAssertEqual(sizes[2], look.signalBackupBytes)
    }

    func testAnImportSendsTheMediaOnThePhoneAndAMeteredOneLeavesItAllWaiting() async throws {
        let runs = phone(.mediaWaiting)
        await importOnce(runs)
        XCTAssertNotNil(runs.status.sourceClock)
        XCTAssertEqual(runs.status.waiting.messages, 0, "the text went up")
        XCTAssertEqual(runs.status.waiting.mediaBytes, FakeImporter.mediaOnPhoneBytes)

    }

    private final class Totals: RunListener, @unchecked Sendable {
        var seen: Set<UInt64> = []
        func progress(phase: RunPhase, done: UInt64, total: UInt64, bytesSent: UInt64, bytesTotal: UInt64) {
            seen.insert(bytesTotal)
        }
    }

    func testAnImportOnWiFiSendsTheMediaOnThePhoneAndLeavesNoneWaiting() throws {
        var script = FakeScript.existing
        script.stepSeconds = 0
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let engine = FakeEngine(script: script, vaultDirectory: directory)
        let tokens = StaticTokenProvider("token")
        let device = engine.newDevice()
        let enrolled = try engine.enrol(
            EnrolRequest(
                vaultURL: "https://vault.example.org", archiveKey: engine.newArchiveKey(),
                deviceSecret: device.deviceSecret, stateDir: directory.path, others: []),
            tokens: tokens)
        let importer = try engine.importer(stateDir: directory.appendingPathComponent("state").path, software: "test")
        let totals = Totals()
        let outcome = try importer.run(
            keys: RunKeys(readKey: enrolled.readKey, deviceSecret: device.deviceSecret, signalBackupKey: Data()),
            source: engine.pathSource(root: "/nonexistent"), tokens: tokens, listener: totals,
            mode: .importing(meteredOK: true, budgetSeconds: nil, pastBreaker: false, skipDisappearing: false))
        XCTAssertEqual(outcome.result, .ok)
        XCTAssertEqual(totals.seen, [FakeImporter.mediaOnPhoneBytes])
        XCTAssertEqual(try importer.status(now: Date()).waiting.mediaBytes, 0)
    }

    func testAnImportThatArchivedNothingLeavesTheWholeBackupWaiting() async throws {
        let runs = phone(.budgetTooShort)
        await importOnce(runs)
        XCTAssertNil(runs.status.sourceClock, "nothing archived")
        XCTAssertEqual(runs.status.waiting.messages, look.messages)
        XCTAssertEqual(runs.status.waiting.mediaBytes, FakeImporter.mediaOnPhoneBytes)
    }

    func testTheBreakerTripsOverWhatWasArchived() async throws {
        let runs = phone(.breaker)
        await importOnce(runs)
        XCTAssertNil(runs.status.breaker, "nothing archived to compare with")
        await importOnce(runs)
        let breaker = try XCTUnwrap(runs.status.breaker)
        XCTAssertNotNil(runs.status.sourceClock, "Archived up to names the first import's backup")
        XCTAssertEqual(breaker.known, look.messages)
        XCTAssertLessThan(breaker.changed, breaker.known)
        await importOnce(runs, pastBreaker: true)
        await importOnce(runs)
        XCTAssertNil(runs.status.breaker, "once past, the archive holds the changed messages")
    }

    func testAFullArchiveIsFullAtItsQuota() async throws {
        let runs = phone(.archiveFull)
        await importOnce(runs)
        let room = try XCTUnwrap(runs.status.archiveFull?.room)
        XCTAssertEqual(room.usedBytes, room.quotaBytes)
    }
}
