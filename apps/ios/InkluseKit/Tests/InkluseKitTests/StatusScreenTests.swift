import Foundation
import XCTest

@testable import InkluseKit

/// The status screen and the notifications against spec/phone-states.json, which fixes for both
/// phones what each state says and offers; and the states no screen may leave without a way on.
@MainActor
final class StatusScreenTests: XCTestCase {
    private let calendar: Calendar = {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        return calendar
    }()

    private let day: TimeInterval = 86_400
    private let now = Date(timeIntervalSince1970: 1_766_400_000)

    private func status(
        reason: RunReason? = nil, lastResult: RunResult = .ok, needsYou: RunReason? = nil,
        phoneLevel: LocalStatus.ClockLevel = .fresh, sourceLevel: LocalStatus.ClockLevel = .fresh,
        stale: LocalStatus.SourceStale = .noNewBackup, diagnostic: String? = nil
    ) -> LocalStatus {
        LocalStatus(
            phoneClock: now.addingTimeInterval(-3_600), sourceClock: now.addingTimeInterval(-7_200),
            lastResult: lastResult, reason: reason, waiting: .init(messages: 0, mediaBytes: 0, forSignal: false),
            breaker: reason == .breaker ? .init(known: 1_000, changed: 300) : nil,
            notify: .init(
                sourceStaleAt: nil, sourceStale: stale, notRunningAt: nil, needsYou: needsYou, repeatEvery: 3 * day),
            diagnostic: diagnostic, phoneClockLevel: phoneLevel, sourceClockLevel: sourceLevel)
    }

    private func screen(
        _ status: LocalStatus, lastOutcome: RunOutcome? = nil, signInEndsAt: Date? = nil,
        notificationsAllowed: Bool = true
    ) -> StatusScreen {
        StatusScreen.make(
            status: status, lastOutcome: lastOutcome, signalBackupBytes: nil, signInEndsAt: signInEndsAt,
            notificationsAllowed: notificationsAllowed, now: now, calendar: calendar)
    }

    // MARK: The shared table

    private struct Table: Decodable {
        struct State: Decodable {
            let sentence: Sentence?
            let buttons: [String]
            let onOpen: Bool
            let notify: String
            let notification: Notification?

            enum CodingKeys: String, CodingKey {
                case sentence, buttons, notify, notification
                case onOpen = "on_open"
            }
        }

        struct Notification: Decodable, Equatable {
            let title: String
            let body: String
        }

        enum Sentence: Decodable {
            case one(String)
            case each(ios: String, android: String)

            init(from decoder: any Decoder) throws {
                if let text = try? decoder.singleValueContainer().decode(String.self) {
                    self = .one(text)
                } else {
                    let both = try decoder.singleValueContainer().decode([String: String].self)
                    self = .each(ios: both["ios"] ?? "", android: both["android"] ?? "")
                }
            }

            var ios: String {
                switch self {
                case .one(let text): text
                case .each(let ios, _): ios
                }
            }
        }

        struct FirstLook: Decodable {
            let room: String
            let roomShort: String

            enum CodingKeys: String, CodingKey {
                case room
                case roomShort = "room_short"
            }
        }

        struct Diagnostic: Decodable {
            let destination: String
        }

        let format: String
        let buttons: [String: String]
        let states: [String: State]
        let firstLook: FirstLook
        let diagnostic: Diagnostic

        enum CodingKeys: String, CodingKey {
            case format, buttons, states, diagnostic
            case firstLook = "first_look"
        }
    }

    private func table() throws -> Table {
        // apps/ios/InkluseKit/Tests/InkluseKitTests/ below the repository's root.
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<6 { root.deleteLastPathComponent() }
        let data = try Data(contentsOf: root.appendingPathComponent("spec/phone-states.json"))
        let table = try JSONDecoder().decode(Table.self, from: data)
        XCTAssertEqual(table.format, "inkluse-phone-states-1")
        XCTAssertGreaterThan(table.states.count, 20, "the table was read")
        return table
    }

    func testThisPhoneSaysAndOffersWhatTheSharedTableFixes() async throws {
        let table = try table()
        XCTAssertEqual(
            Set(table.states.keys), Set(PhoneState.allCases.map(\.rawValue)), "the same states on both sides")
        XCTAssertEqual(Set(table.buttons.keys), Set(PhoneButton.allCases.map(\.rawValue)))
        for button in PhoneButton.allCases {
            XCTAssertEqual(table.buttons[button.rawValue], button.label, button.rawValue)
        }
        for state in PhoneState.allCases {
            guard let row = table.states[state.rawValue] else { continue }
            XCTAssertEqual(state.sentence, row.sentence?.ios, state.rawValue)
            XCTAssertEqual(state.buttons.map(\.rawValue), row.buttons, state.rawValue)
            XCTAssertEqual(state.onOpen, row.onOpen, state.rawValue)
            XCTAssertEqual(state.notify.rawValue, row.notify, state.rawValue)
            XCTAssertEqual(
                state.notification.map { Table.Notification(title: $0.title, body: $0.body) }, row.notification,
                state.rawValue)
        }
        XCTAssertEqual(PhoneText.firstLookRoom, table.firstLook.room)
        XCTAssertEqual(PhoneText.firstLookRoomShort, table.firstLook.roomShort)
        XCTAssertEqual(PhoneText.diagnosticDestination, table.diagnostic.destination)
    }

    func testEveryReasonTheLibraryReportsIsShownWithTheTableSentenceAndButtons() async throws {
        for reason in RunReason.allCases {
            let state = PhoneState(reason)
            let shown = screen(status(reason: reason, lastResult: .failed, diagnostic: "rule")).shown
            XCTAssertEqual(shown.state, state, "\(reason)")
            XCTAssertEqual(shown.buttons, state.buttons, "\(reason)")
            XCTAssertFalse(shown.sentence?.contains("{") ?? false, "\(reason): \(shown.sentence ?? "")")
        }
    }

    // MARK: No state without a way on

    func testAStatusThatIsOkButDaysOldOffersARun() async {
        let stale = screen(status(phoneLevel: .alarm, sourceLevel: .alarm))
        XCTAssertEqual(stale.shown.state, .notRunning)
        XCTAssertNotNil(stale.sentence, "a clock past its alarm is said on the status screen")
        XCTAssertTrue(stale.buttons.contains { $0.startsRun }, "the person can start a run")
        XCTAssertTrue(stale.runsOnOpen, "and opening the app starts one")

        let warned = screen(status(phoneLevel: .warning))
        XCTAssertTrue(warned.runsOnOpen, "a clock past the warning threshold runs on open too")

        let fresh = screen(status())
        XCTAssertEqual(fresh.shown.state, .ok)
        XCTAssertTrue(fresh.buttons.contains(.archiveNow), "a fresh status still offers a run")
        XCTAssertFalse(fresh.runsOnOpen, "but does not start one by itself")

        let signal = screen(status(sourceLevel: .alarm))
        XCTAssertEqual(signal.shown.state, .noNewBackup, "a source clock stale because Signal wrote nothing")
        let behind = screen(status(sourceLevel: .alarm, stale: .importBehind))
        XCTAssertEqual(behind.shown.state, .ok, "behind is a notification; the screen says the run's own state")
    }

    func testAStateOnlyThePersonCanEndIsShownBeforeTheLastRunsOwnReason() async {
        let shown = screen(status(reason: .vaultUnreachable, lastResult: .failed, needsYou: .framesLeftOut))
        XCTAssertEqual(shown.shown.state, .framesLeftOut)
    }

    func testAFolderThatCannotBeReadOffersAWayOut() async {
        let shown = screen(status(reason: .cannotReadFolder, lastResult: .failed, needsYou: .cannotReadFolder))
        XCTAssertTrue(shown.buttons.contains(.chooseFolder))
        XCTAssertTrue(shown.buttons.contains(.continueImport))
        XCTAssertTrue(shown.buttons.contains(.shareDiagnostic), "the likeliest first failure can be reported")
    }

    func testAFullArchiveSaysTheServersNumbersWhereItGaveThem() async {
        var full = status(reason: .archiveFull, lastResult: .failed, needsYou: .archiveFull)
        full.archiveFull = ArchiveFull(
            code: "quota_exceeded", room: ArchiveRoom(usedBytes: 12_400_000_000, quotaBytes: 50_000_000_000))
        let shown = screen(full)
        XCTAssertEqual(shown.shown.state, .archiveFull)
        XCTAssertTrue(shown.sentence?.contains("server (12.4 GB of 50.0 GB).") ?? false, shown.sentence ?? "")
        XCTAssertEqual(shown.buttons, [.continueImport])
        XCTAssertTrue(shown.runsOnOpen, "opened once the operator made room, it continues")

        let plan = NotificationPlan.plan(status: full, now: now, calendar: calendar, ledger: .init(), buildDate: nil)
        let body = plan.first { $0.kind == .needsYou }?.body ?? ""
        XCTAssertTrue(body.contains("(12.4 GB of 50.0 GB)"), "it notifies with the numbers: \(body)")

        // The server's own storage full: no numbers of the archive's to give.
        full.archiveFull = ArchiveFull(code: "storage_full", room: nil)
        let bare = screen(full).sentence ?? ""
        XCTAssertTrue(bare.contains("full at the Inkluse server. "), bare)
        XCTAssertFalse(bare.contains("(") || bare.contains("{"), bare)
    }

    func testTheFirstLookSaysTheRoomAtTheServerAgainstTheAttachments() async {
        var look = FakeImporter.sampleFirstLook(now: now)
        look.archiveRoom = ArchiveRoom(usedBytes: 0, quotaBytes: 50_000_000_000)
        let room = FirstLookText.room(look)
        XCTAssertEqual(room?.short, false)
        XCTAssertTrue(room?.text.contains("50.0 GB") ?? false, room?.text ?? "")
        XCTAssertTrue(room?.text.contains("31.2 GB") ?? false, room?.text ?? "")

        look.archiveRoom = ArchiveRoom(usedBytes: 40_000_000_000, quotaBytes: 50_000_000_000)
        let short = FirstLookText.room(look)
        XCTAssertEqual(short?.short, true)
        XCTAssertTrue(short?.text.contains("10.0 GB") ?? false, short?.text ?? "")

        look.archiveRoom = ArchiveRoom(usedBytes: 60_000_000_000, quotaBytes: 50_000_000_000)
        XCTAssertTrue(
            FirstLookText.room(look)?.text.contains("room for 0 bytes more") ?? false, "over quota is no room")

        look.archiveRoom = nil
        XCTAssertNil(FirstLookText.room(look), "a server that states no quota: nothing said")
    }

    func testAFirstImportWhoseAppWasEndedSaysItStoppedWithWhatWaits() async {
        // What the library leaves when the app is ended mid-import, before any checkpoint.
        var stopped = status(lastResult: .cancelled)
        stopped.phoneClock = nil
        stopped.sourceClock = nil
        stopped.phoneClockLevel = nil
        stopped.sourceClockLevel = nil
        stopped.waiting = .init(messages: 0, mediaBytes: 28_400_000_000, forSignal: false)
        let shown = screen(stopped)
        XCTAssertEqual(shown.shown.state, .cancelled)
        XCTAssertEqual(shown.buttons, [.continueImport])
        XCTAssertTrue(shown.runsOnOpen)
        XCTAssertEqual(
            shown.lines.map(\.value), ["nothing yet", "stopped", "0 messages, 28.4 GB of media"])
    }

    func testTheProgressNamesItsStepAndWhatItsFiguresCount() async {
        XCTAssertEqual(
            ProgressText.line(.init(phase: .scanning, done: 1, total: 100, bytesSent: 0, bytesTotal: 0)),
            "Step 1 of 3: reading Signal's backup, 1%")
        XCTAssertEqual(
            ProgressText.line(.init(phase: .text, done: 45, total: 100, bytesSent: 0, bytesTotal: 0)),
            "Step 2 of 3: archiving messages, 45%")
        XCTAssertEqual(
            ProgressText.line(
                .init(
                    phase: .media, done: 3, total: 10, bytesSent: 9_300_000_000, bytesTotal: 31_000_000_000,
                    secondsLeft: 7_300)),
            "Step 3 of 3: archiving media, 30% · 9.3 GB of 31.0 GB sent · about 2 h left at this speed")
        XCTAssertEqual(ProgressText.timeLeft(1_500), "about 25 min left at this speed")
        XCTAssertEqual(ProgressText.timeLeft(20), "about 1 min left at this speed")
    }

    func testABreakerOffersTheDiagnostic() async {
        let shown = screen(status(reason: .breaker, lastResult: .failed, needsYou: .breaker, diagnostic: "rule"))
        XCTAssertEqual(shown.buttons, [.shareDiagnostic, .importAnyway])
        XCTAssertTrue(shown.sentence?.hasPrefix("300 of 1,000 archived messages") ?? false, shown.sentence ?? "")
    }

    func testTheLastWeekOfASignInDoesNotHideContinueImport() async {
        let shown = screen(status(lastResult: .unfinished), signInEndsAt: now.addingTimeInterval(3 * day))
        XCTAssertEqual(shown.shown.state, .budgetSpent)
        XCTAssertTrue(shown.buttons.contains(.continueImport))
        XCTAssertTrue(shown.buttons.contains(.signIn))
    }

    func testNotificationsThatAreOffAreSaidWithTheWayToTurnThemOn() async {
        let shown = screen(status(reason: .vaultUnreachable, lastResult: .failed), notificationsAllowed: false)
        XCTAssertEqual(shown.below.map(\.state), [.notificationsOff])
        XCTAssertEqual(shown.buttons, [.continueImport, .turnOnNotifications])
        XCTAssertTrue(screen(status()).below.isEmpty)
    }

    // MARK: Runs the library refused

    /// An engine whose import run fails with an error, as the library does when the phone's
    /// storage is full or its state directory cannot be written.
    private final class FailingRuns: Engine, @unchecked Sendable {
        let fake: FakeEngine
        init(_ fake: FakeEngine) { self.fake = fake }

        func newArchiveKey() throws -> String { fake.newArchiveKey() }
        func parseArchiveKey(_ text: String) throws -> ArchiveKeyInfo { try fake.parseArchiveKey(text) }
        func sameArchiveKey(_ a: String, _ b: String) -> Bool { fake.sameArchiveKey(a, b) }
        func signalBackupKey(recoveryKey: String) throws -> Data { try fake.signalBackupKey(recoveryKey: recoveryKey) }
        func newDevice() throws -> DeviceKeys { fake.newDevice() }
        func myArchives(vaultURL: String, tokens: any TokenProvider) throws -> [ArchiveSummary] {
            try fake.myArchives(vaultURL: vaultURL, tokens: tokens)
        }
        func look(vaultURL: String, archiveKey: String, tokens: any TokenProvider) throws -> ArchiveState {
            try fake.look(vaultURL: vaultURL, archiveKey: archiveKey, tokens: tokens)
        }
        func enrol(_ request: EnrolRequest, tokens: any TokenProvider) throws -> Enrolled {
            try fake.enrol(request, tokens: tokens)
        }
        func issueReadKey(vaultURL: String, archiveKey: String, stateDir: String, tokens: any TokenProvider) throws
            -> String
        {
            try fake.issueReadKey(vaultURL: vaultURL, archiveKey: archiveKey, stateDir: stateDir, tokens: tokens)
        }
        func rotate(vaultURL: String, archiveKey: String, stateDir: String, tokens: any TokenProvider) throws -> String
        {
            try fake.rotate(vaultURL: vaultURL, archiveKey: archiveKey, stateDir: stateDir, tokens: tokens)
        }
        func retire(
            vaultURL: String, archiveKey: String, stateDir: String, device: String, action: OtherDeviceAction,
            tokens: any TokenProvider
        ) throws -> ArchiveState {
            try fake.retire(
                vaultURL: vaultURL, archiveKey: archiveKey, stateDir: stateDir, device: device, action: action,
                tokens: tokens)
        }
        func importer(stateDir: String, software: String) throws -> any Importer {
            Failing(try fake.importer(stateDir: stateDir, software: software))
        }
        func pathSource(root: String) -> any Source { fake.pathSource(root: root) }

        final class Failing: Importer, @unchecked Sendable {
            let inner: any Importer
            init(_ inner: any Importer) { self.inner = inner }
            func run(
                keys: RunKeys, source: any Source, tokens: any TokenProvider, listener: any RunListener, mode: RunMode
            ) throws -> RunOutcome {
                throw EngineError.failed("This phone's storage failed: storage full.")
            }
            func cancel() {}
            func expire() {}
            func forgetDevice() throws {}
            func status(now: Date) throws -> LocalStatus { try inner.status(now: now) }
            func rememberFailure(reason: RunReason, detail: String) throws {
                try inner.rememberFailure(reason: reason, detail: detail)
            }
        }
    }

    private func finishedPhone(_ engine: any Engine, fake: FakeEngine, progress: SetupProgress = SetupProgress())
        -> RunController
    {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let secrets = MemorySecretStore()
        let tokens = StaticTokenProvider("token")
        let device = fake.newDevice()
        let enrolled = try! fake.enrol(
            EnrolRequest(
                vaultURL: "https://vault.example.org", archiveKey: fake.newArchiveKey(),
                deviceSecret: device.deviceSecret, stateDir: directory.path, others: []),
            tokens: tokens)
        secrets.writeString(enrolled.readKey, for: .readKey)
        secrets.writeJSON(StoredDeviceKey(secret: device.deviceSecret, id: device.deviceId), for: .deviceKey)
        secrets.write(try! fake.signalBackupKey(recoveryKey: FakeEngine.sampleRecoveryKey), for: .signalBackupKey)
        return RunController(
            engine: engine, secrets: secrets, progress: MemoryProgressStore(progress), tokens: tokens,
            stateDir: directory.appendingPathComponent("state").path, software: "Inkluse test",
            sourceRoot: { "/nonexistent" }, networkIsMetered: { [weak self] in self?.metered ?? true })
    }

    private var metered = false

    func testARunThatFailsWithAnErrorIsSaidOnTheStatusScreen() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let fake = FakeEngine(script: .existing, vaultDirectory: directory)
        let runs = finishedPhone(FailingRuns(fake), fake: fake)

        XCTAssertTrue(runs.startImport(trigger: .foreground))
        let outcome = await runs.waitUntilIdle()
        XCTAssertEqual(outcome?.result, .failed)

        let shown = StatusScreen.make(
            status: runs.status, lastOutcome: runs.lastOutcome, signalBackupBytes: nil, now: Date(),
            calendar: calendar)
        XCTAssertEqual(shown.shown.state, .storageFailed, "a failed run is said")
        XCTAssertTrue(shown.sentence?.contains("storage") ?? false, "with what went wrong")
        XCTAssertTrue(runs.diagnostic?.contains("storage full") ?? false, "and the error to share")
    }

    // MARK: Media and the network

    private func importingRun(mobileData: Bool, steps: Int = 400) -> (RunController, FakeEngine) {
        var script = FakeScript.existing
        script.runSteps = steps
        script.stepSeconds = 0.02
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let fake = FakeEngine(script: script, vaultDirectory: directory)
        var progress = SetupProgress()
        progress.mediaOnMobileData = mobileData
        return (finishedPhone(fake, fake: fake, progress: progress), fake)
    }

    private func waitForProgress(_ runs: RunController) async throws {
        for _ in 0..<300 {
            if case .importing(_, .some) = runs.activity { return }
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTFail("no progress reached the controller")
    }

    func testAnImportStopsSendingMediaWhenTheNetworkTurnsMeteredWithoutPermission() async throws {
        metered = false
        let (runs, _) = importingRun(mobileData: false)
        XCTAssertTrue(runs.startImport(trigger: .nightly))
        try await waitForProgress(runs)

        metered = true
        runs.networkChanged()
        let outcome = await runs.waitUntilIdle()
        XCTAssertEqual(runs.restartsForNetwork, 1)
        XCTAssertEqual(outcome?.reason, .meteredNetwork, "the run went on without media")
        XCTAssertEqual(outcome?.result, .okMediaWaiting)
    }

    func testAnImportGoesOnWithMediaWhenMobileDataIsAllowedOrThePersonStopsIt() async throws {
        metered = false
        let (allowed, _) = importingRun(mobileData: true, steps: 100)
        XCTAssertTrue(allowed.startImport(trigger: .foreground))
        try await waitForProgress(allowed)
        metered = true
        allowed.networkChanged()
        let sent = await allowed.waitUntilIdle()
        XCTAssertEqual(allowed.restartsForNetwork, 0, "mobile data is allowed: nothing to stop")
        XCTAssertEqual(sent?.result, .ok, "and the media went up")

        metered = false
        let (stopped, _) = importingRun(mobileData: false)
        XCTAssertTrue(stopped.startImport(trigger: .foreground))
        try await waitForProgress(stopped)
        metered = true
        stopped.networkChanged()
        stopped.cancel()
        let outcome = await stopped.waitUntilIdle()
        XCTAssertEqual(outcome?.result, .cancelled, "the person's stop is not undone by a restart")
    }
}
