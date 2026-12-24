import Foundation
import XCTest

@testable import InkluseKit

final class PolicyTests: XCTestCase {
    private var berlin: Calendar {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "Europe/Berlin")!
        return calendar
    }

    private func date(_ text: String) -> Date { ISO8601DateFormatter().date(from: text)! }

    func testTheNightlyRunIsAskedForAtTheNextTwoOClockAtLeastAnHourAway() {
        // 01:30 in Berlin: tonight's 02:00 is too close, so tomorrow's.
        XCTAssertEqual(
            SchedulePolicy.nightlyEarliestBegin(after: date("2026-12-22T00:30:00Z"), calendar: berlin),
            date("2026-12-23T01:00:00Z"))
        // 23:00: the coming night.
        XCTAssertEqual(
            SchedulePolicy.nightlyEarliestBegin(after: date("2026-12-22T22:00:00Z"), calendar: berlin),
            date("2026-12-23T01:00:00Z"))
    }

    private let day: TimeInterval = 86_400

    private func status(
        needsYou: RunReason?, since: String = "2026-12-22T03:52:00Z", stale: LocalStatus.SourceStale = .noNewBackup,
        leftOut: UInt64 = 0
    ) -> LocalStatus {
        LocalStatus(
            phoneClock: date("2026-12-22T03:52:00Z"), sourceClock: date("2026-12-20T02:31:00Z"), lastResult: .ok,
            reason: needsYou, waiting: .init(messages: 0, mediaBytes: 0, forSignal: false), breaker: nil,
            notify: .init(
                sourceStaleAt: date("2026-12-23T02:31:00Z"), sourceStale: stale, notRunningAt: nil, needsYou: needsYou,
                needsYouAt: needsYou.map { _ in date(since) }, repeatEvery: 3 * day),
            framesLeftOut: leftOut)
    }

    private func plan(_ status: LocalStatus, at now: Date, _ ledger: NotificationLedger = .init())
        -> [PlannedNotification]
    {
        NotificationPlan.plan(status: status, now: now, calendar: berlin, ledger: ledger, buildDate: nil)
    }

    func testANotificationTheSystemTookIsNotGivenAgainButRepeatsWhileItsStateStands() {
        let now = date("2026-12-22T12:00:00Z")
        let status = status(needsYou: .rotatedElsewhere)
        let first = plan(status, at: now)
        let atOnce = first.filter { $0.kind == .needsYou && $0.fireAt == nil }
        XCTAssertEqual(atOnce.count, 1, "a needs-you state is due from when it began")
        XCTAssertEqual(atOnce.first?.title, PhoneState.rotatedElsewhere.notification?.title)

        var ledger = NotificationLedger()
        ledger.given(first, planned: first, at: now)
        let again = plan(status, at: now.addingTimeInterval(3_600), ledger)
        XCTAssertFalse(again.contains { $0.kind == .needsYou && $0.fireAt == nil }, "not given twice")
        XCTAssertTrue(
            again.contains { $0.kind == .needsYou && $0.fireAt == date("2026-12-25T03:52:00Z") },
            "and due again three days after it began, while nothing runs: \(again.map(\.fireAt))")

        // A week later, the repeats handed over meanwhile were taken; none is due at once.
        let week = plan(status, at: now.addingTimeInterval(7 * day), ledger)
        XCTAssertFalse(week.contains { $0.kind == .needsYou && $0.fireAt == nil })

        // Another reason is a new series, due at once.
        let other = self.status(needsYou: .wrongSignalKey, since: "2026-12-22T11:00:00Z")
        XCTAssertTrue(plan(other, at: now, ledger).contains { $0.kind == .needsYou && $0.fireAt == nil })
    }

    func testANotificationThatCouldNotBeShownIsGivenOnceNotificationsAreOn() {
        let now = date("2026-12-22T12:00:00Z")
        let status = status(needsYou: .breaker)
        // Planned before the person answered the permission prompt: nothing was shown.
        var unasked = NotificationLedger()
        unasked.notAllowed()
        _ = plan(status, at: now, unasked)
        let on = plan(status, at: now.addingTimeInterval(3_600), unasked)
        XCTAssertTrue(on.contains { $0.kind == .needsYou && $0.fireAt == nil }, "given once they are on")

        // Given while allowed; then turned off, and the repeat came while they were off.
        var ledger = NotificationLedger()
        let first = plan(status, at: now)
        ledger.given(first, planned: first, at: now)
        ledger.notAllowed()
        let later = plan(status, at: now.addingTimeInterval(4 * day), ledger)
        XCTAssertTrue(
            later.contains { $0.kind == .needsYou && $0.fireAt == nil }, "the repeat missed while off comes at once")
    }

    func testAClockThatStaysStaleIsAnnouncedAgain() {
        let now = Date(timeIntervalSince1970: 1_766_400_000)
        let status = LocalStatus(
            phoneClock: now.addingTimeInterval(-10 * day), sourceClock: now.addingTimeInterval(-10 * day),
            lastResult: .ok, reason: nil, waiting: .init(messages: 0, mediaBytes: 0, forSignal: false), breaker: nil,
            notify: .init(
                sourceStaleAt: now.addingTimeInterval(-7 * day), notRunningAt: now.addingTimeInterval(-7 * day),
                needsYou: nil, repeatEvery: 3 * day))
        let planned = plan(status, at: now)
        XCTAssertTrue(
            planned.contains { $0.kind == .notRunning && $0.fireAt == nil },
            "a week after its alarm the stale phone clock is due again")
        XCTAssertTrue(
            planned.contains { $0.kind == .sourceStale && $0.fireAt == nil }, "and so is the stale source clock")
    }

    func testEveryStateOnlyThePersonCanEndNotifiesAtOnceAndOffersAWayOn() {
        let now = date("2026-12-22T12:00:00Z")
        for state in PhoneState.allCases where state.notify == .needsYou {
            guard let reason = RunReason.allCases.first(where: { PhoneState($0) == state }) else {
                return XCTFail("\(state) is a reason's state")
            }
            let status = status(needsYou: reason, leftOut: reason == .framesLeftOut ? 3 : 0)
            let notice = plan(status, at: now).first { $0.kind == .needsYou && $0.fireAt == nil }
            XCTAssertEqual(notice?.title, state.notification?.title, "\(reason) notifies at once")
            let screen = StatusScreen.make(
                status: status, lastOutcome: nil, signalBackupBytes: nil, now: now, calendar: berlin)
            XCTAssertEqual(screen.shown.state, state, "\(reason): the status screen shows its state")
            XCTAssertFalse(screen.shown.buttons.isEmpty, "\(reason) offers what to do")
            XCTAssertFalse(screen.sentence?.contains("{") ?? true, screen.sentence ?? "no sentence")
        }
        let leftOut = status(needsYou: .framesLeftOut, leftOut: 3)
        let screen = StatusScreen.make(
            status: leftOut, lastOutcome: nil, signalBackupBytes: nil, now: now, calendar: berlin)
        XCTAssertTrue(screen.sentence?.hasPrefix("3 items") ?? false, screen.sentence ?? "")
        XCTAssertTrue(
            screen.lines.contains { $0.label == "Left out" && $0.value.contains("3 items") }, "\(screen.lines)")
    }

    func testTheSourceStaleNotificationBlamesSignalOnlyWhenSignalWroteNothingNewer() {
        let now = date("2026-12-22T12:00:00Z")
        func title(_ stale: LocalStatus.SourceStale) -> String {
            plan(status(needsYou: nil, stale: stale), at: now).first { $0.kind == .sourceStale }?.title ?? ""
        }
        XCTAssertEqual(title(.noNewBackup), PhoneState.noNewBackup.notification?.title)
        XCTAssertEqual(title(.importBehind), PhoneState.importBehind.notification?.title)
    }

    func testTheNightlyRunGetsNoBudgetTheSealReserveCouldSwallow() {
        // The library keeps a reserve for its closing seal off every budget; a budget near it lets
        // a run on a long history get nowhere. iOS never states how long a processing task lasts,
        // so the nightly run has none and ends when the task expires.
        guard
            case .importing(_, let budget, _, _) = SchedulePolicy.importMode(
                trigger: .nightly, progress: SetupProgress(), pastBreaker: false, networkIsMetered: false)
        else { return XCTFail("the nightly run imports") }
        XCTAssertNil(budget)
    }

    func testMediaGoesUpOnAnUnmeteredNetworkAndOnMobileDataOnlyWhenAllowed() {
        // The library uploads no media at all when told the network is metered, so passing the
        // person's mobile-data switch alone would hold every attachment back on Wi-Fi too.
        func meteredOK(metered: Bool, allowed: Bool) -> Bool {
            var progress = SetupProgress()
            progress.mediaOnMobileData = allowed
            guard
                case .importing(let ok, _, _, _) = SchedulePolicy.importMode(
                    trigger: .nightly, progress: progress, pastBreaker: false, networkIsMetered: metered)
            else { return false }
            return ok
        }
        XCTAssertTrue(meteredOK(metered: false, allowed: false))
        XCTAssertFalse(meteredOK(metered: true, allowed: false))
        XCTAssertTrue(meteredOK(metered: true, allowed: true))
    }

    func testTheSignInEndIsAnnouncedAWeekAheadAndOnTheStatusScreenInItsLastWeek() {
        var progress = SetupProgress()
        progress.signedInAt = date("2026-07-01T10:00:00Z")
        progress.signInDays = 180
        let ends = progress.signInEndsAt!
        let early = date("2026-12-01T12:00:00Z")
        let plan = NotificationPlan.plan(
            status: .empty, now: early, calendar: berlin, ledger: .init(), buildDate: nil, signInEndsAt: ends)
        XCTAssertEqual(plan.first { $0.kind == .signInEnding }?.fireAt, date("2026-12-21T10:00:00Z"))
        XCTAssertNil(
            StatusScreen.make(
                status: .empty, lastOutcome: nil, signalBackupBytes: nil, signInEndsAt: ends, now: early,
                calendar: berlin
            ).sentence)
        let late = StatusScreen.make(
            status: .empty, lastOutcome: nil, signalBackupBytes: nil, signInEndsAt: ends,
            now: date("2026-12-24T12:00:00Z"), calendar: berlin)
        XCTAssertEqual(late.below.map(\.state), [.signInEnding])
        XCTAssertEqual(late.buttons, [.archiveNow, .signIn], "the sign-in's end takes no button away")
    }

    func testANotificationShownStaysOnlyWhileItsSeriesStands() {
        let now = date("2026-12-24T12:00:00Z")
        let ending = date("2026-12-28T10:00:00Z")
        let before = NotificationPlan.plan(
            status: status(needsYou: .rotatedElsewhere), now: now, calendar: berlin, ledger: .init(), buildDate: nil,
            signInEndsAt: ending)
        let shown = before.filter { $0.fireAt == nil }.map(\.identifier)
        XCTAssertEqual(
            Set(before.filter { $0.fireAt == nil }.map(\.kind)), [.needsYou, .signInEnding, .sourceStale], "\(shown)")
        XCTAssertEqual(
            NotificationPlan.outdated(shown: shown, plan: before), [], "nothing shown is outdated while it stands")

        // Signed in again, the needs-you state over, the clocks fresh: none of those notices is true.
        let fresh = LocalStatus(
            phoneClock: now, sourceClock: now, lastResult: .ok, reason: nil,
            waiting: .init(messages: 0, mediaBytes: 0, forSignal: false), breaker: nil,
            notify: .init(
                sourceStaleAt: now.addingTimeInterval(3 * day), notRunningAt: now.addingTimeInterval(3 * day),
                needsYou: nil, repeatEvery: 3 * day))
        let after = NotificationPlan.plan(
            status: fresh, now: now, calendar: berlin, ledger: .init(), buildDate: nil,
            signInEndsAt: now.addingTimeInterval(180 * day))
        XCTAssertEqual(Set(NotificationPlan.outdated(shown: shown, plan: after)), Set(shown))

        // Another reason only the person can end is a new series; the old reason's notice goes.
        let other = NotificationPlan.plan(
            status: status(needsYou: .wrongSignalKey, since: "2026-12-24T11:00:00Z"), now: now, calendar: berlin,
            ledger: .init(), buildDate: nil, signInEndsAt: ending)
        XCTAssertEqual(NotificationPlan.outdated(shown: shown, plan: other), shown.filter { $0.hasPrefix("needs-you") })
    }

    func testANotificationDueAtOnceSurvivesAPlanAppliedAgainBeforeItShows() {
        // Signed in two days ago: the reminder is due at once, and the sign-in asks for the
        // permission and plans again when it is answered, well inside the second the system
        // takes to show it.
        let signedIn = date("2026-12-22T06:00:00Z")
        let now = signedIn.addingTimeInterval(2 * day)
        var status = LocalStatus.empty
        status.notify.repeatEvery = 3 * day
        status.notify.setupReminderAfter = day
        func plan(_ ledger: NotificationLedger, step: Date? = signedIn) -> [PlannedNotification] {
            NotificationPlan.plan(
                status: status, now: now, calendar: berlin, ledger: ledger, buildDate: nil, setupStepAt: step)
        }
        let first = plan(.init())
        let due = first.filter { $0.fireAt == nil }.map(\.identifier)
        XCTAssertEqual(due.count, 1, "\(first.map(\.identifier))")
        var ledger = NotificationLedger()
        ledger.given(first, planned: first, at: now)

        let again = plan(ledger)
        XCTAssertFalse(again.contains { $0.fireAt == nil }, "counted given, not handed over twice")
        let pending = first.map(\.identifier)
        let withdrawn = NotificationPlan.withdrawn(pending: pending, dueAtOnce: Set(due), plan: again)
        XCTAssertEqual(withdrawn, pending.filter { !due.contains($0) }, "the one due at once stays pending")

        // A step done meanwhile starts the series anew: the one due at once is not true any more.
        let moved = plan(ledger, step: now)
        XCTAssertEqual(NotificationPlan.withdrawn(pending: pending, dueAtOnce: Set(due), plan: moved), pending)
    }

    func testASetupLeftUnfinishedIsRemindedOfADayAfterItsNewestStepUntilStartImport() {
        let signedIn = date("2026-12-22T20:00:00Z")
        var before = LocalStatus.empty
        before.notify.repeatEvery = 3 * day
        before.notify.setupReminderAfter = day
        // Before any run the status has no clocks; a status of a check carries some, which do not
        // count while setup is not through.
        before.notify.sourceStaleAt = date("2026-12-20T00:00:00Z")

        let evening = NotificationPlan.plan(
            status: before, now: signedIn.addingTimeInterval(600), calendar: berlin, ledger: .init(), buildDate: nil,
            setupStepAt: signedIn)
        XCTAssertEqual(Set(evening.map(\.kind)), [.setupUnfinished], "only the reminder stands during setup")
        XCTAssertEqual(evening.first?.fireAt, signedIn.addingTimeInterval(day), "a day after the step")
        XCTAssertEqual(evening.dropFirst().first?.fireAt, signedIn.addingTimeInterval(4 * day), "then every repeat")
        XCTAssertEqual(evening.first?.title, PhoneState.setupUnfinished.notification?.title)

        // Two days later nothing happened: due now.
        let later = NotificationPlan.plan(
            status: before, now: signedIn.addingTimeInterval(2 * day), calendar: berlin, ledger: .init(),
            buildDate: nil, setupStepAt: signedIn)
        XCTAssertTrue(later.contains { $0.kind == .setupUnfinished && $0.fireAt == nil })

        // The next step plans it anew from there; the one shown before is outdated.
        let shown = later.filter { $0.fireAt == nil }.map(\.identifier)
        let step = signedIn.addingTimeInterval(2 * day + 60)
        let next = NotificationPlan.plan(
            status: before, now: step, calendar: berlin, ledger: .init(), buildDate: nil, setupStepAt: step)
        XCTAssertEqual(next.first?.fireAt, step.addingTimeInterval(day))
        XCTAssertEqual(NotificationPlan.outdated(shown: shown, plan: next), shown)

        // Start import: setup is through, the reminder and anything shown of it go.
        let through = NotificationPlan.plan(
            status: before, now: step, calendar: berlin, ledger: .init(), buildDate: nil)
        XCTAssertFalse(through.contains { $0.kind == .setupUnfinished })
        XCTAssertEqual(NotificationPlan.outdated(shown: shown, plan: through), shown)

        // No status read: no delay known, no reminder at every step.
        XCTAssertTrue(
            NotificationPlan.plan(
                status: .empty, now: step, calendar: berlin, ledger: .init(), buildDate: nil, setupStepAt: step
            ).isEmpty)
    }

    func testTheFirstLookNamesItsSpanInOneFormWithTheYearWhereItIsNeeded() {
        func span(_ first: String, _ last: String) -> String {
            let look = FirstLook(
                messages: 120, chats: 3, firstMessageAt: date(first), lastMessageAt: date(last), attachments: 0,
                attachmentBytes: 0, attachmentsMissing: 0, signalBackupBytes: 0, disappearingChats: 0,
                disappearingMessages: 0, signalVersion: nil)
            return FirstLookText.lines(look, now: date("2026-12-23T12:00:00Z"), calendar: berlin)[0]
        }
        XCTAssertEqual(span("2026-11-01T10:00:00Z", "2026-12-03T10:00:00Z"), "120 messages in 3 chats, 1 Nov to 3 Dec.")
        XCTAssertEqual(
            span("2016-03-12T10:00:00Z", "2026-12-22T10:00:00Z"), "120 messages in 3 chats, 12 Mar 2016 to 22 Dec 2026."
        )
    }

    func testThePKCEChallengeIsTheRFC7636Example() {
        XCTAssertEqual(
            Pkce.challenge(forVerifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    }

    func testASignInAnswerOfAnotherAttemptIsRefused() {
        let client = OidcClient()
        let callback = URL(string: "com.frederikberg.inkluse:/signed-in?code=abc&state=other")!
        XCTAssertThrowsError(try client.parseCallback(callback, expectedState: "mine"))
        XCTAssertEqual(
            try client.parseCallback(
                URL(string: "com.frederikberg.inkluse:/signed-in?code=abc&state=mine")!, expectedState: "mine"),
            "abc")
    }

    func testAVaultAddressIsHTTPSUnlessItIsThisMachine() {
        XCTAssertEqual(VaultAddress.normalize(" inkluse.example.org/ ")?.absoluteString, "https://inkluse.example.org")
        XCTAssertNil(VaultAddress.normalize("http://inkluse.example.org"))
        XCTAssertEqual(VaultAddress.normalize("http://localhost:8000")?.absoluteString, "http://localhost:8000")
    }

    func testTheBlockingTokenProviderHandsOverTheAnswerAndTheError() throws {
        let ok = BlockingTokenProvider { force in force ? "fresh" : "cached" }
        XCTAssertEqual(try ok.token(forceRefresh: true), "fresh")
        let refused = BlockingTokenProvider { _ in throw EngineError.signedOut }
        XCTAssertThrowsError(try refused.token(forceRefresh: false)) { XCTAssertEqual($0 as? EngineError, .signedOut) }
    }
}

final class NoticesTests: XCTestCase {
    func testTheNoticesInTheAppNameEveryLinkedCrateWithItsLicence() throws {
        // apps/ios/InkluseKit/Tests/InkluseKitTests/ below the repository's root.
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<6 { root.deleteLastPathComponent() }
        let data = try Data(contentsOf: root.appendingPathComponent("apps/ios/Inkluse/ThirdPartyNotices.json"))
        let notices = try XCTUnwrap(ThirdPartyNotices.read(data), "the app's file reads")
        let names = Set(notices.packages.map(\.name))
        XCTAssertGreaterThan(names.count, 100)
        for crate in ["rusqlite", "sqlcipher-src", "uniffi", "openssl-src"] {
            XCTAssertTrue(names.contains(crate), crate)
        }
        XCTAssertFalse(names.contains { $0.hasPrefix("inkluse-") }, "Inkluse's own crates are not third parties")
        XCTAssertTrue(notices.packages.allSatisfy { !$0.license.isEmpty }, "every crate names its licence")
        // A crate bundling a C library ships that library's notice one folder down.
        let sqlcipher = try XCTUnwrap(notices.packages.first { $0.name == "sqlcipher-src" })
        XCTAssertTrue(notices.texts(of: sqlcipher).contains { $0.contains("ZETETIC") }, "SQLCipher's own notice")

        XCTAssertNil(ThirdPartyNotices.read(Data(#"{"format":"x","packages":[],"texts":[]}"#.utf8)))
        XCTAssertNil(
            ThirdPartyNotices.read(
                Data(
                    #"{"format":"inkluse-third-party-notices-1","packages":[{"name":"a","license":"MIT","repository":"","texts":[3]}],"texts":[]}"#
                        .utf8)), "an index that points nowhere")
    }
}
