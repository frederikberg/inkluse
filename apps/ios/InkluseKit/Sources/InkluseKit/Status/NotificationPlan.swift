import Foundation

/// One local notification to hand to the system: an occurrence of a series that is due at its
/// time and again every `notify.repeatEvery` while it stands.
public struct PlannedNotification: Equatable, Sendable {
    public enum Kind: String, Sendable, CaseIterable, Codable {
        case sourceStale = "source-stale"
        case notRunning = "not-running"
        case needsYou = "needs-you"
        case signInEnding = "sign-in-ending"
        case buildEnding = "build-ending"
        case setupUnfinished = "setup-unfinished"
    }

    public var kind: Kind
    /// `nil` fires at once: the occurrence is already due.
    public var fireAt: Date?
    /// The time this occurrence is due.
    public var occurrence: Date
    /// When the series began; a new one starts when it moves.
    public var series: Date
    public var title: String
    public var body: String

    public var identifier: String { "\(kind.rawValue)-\(Int(occurrence.timeIntervalSince1970))" }
}

/// Which occurrences the system has taken, so a notification already given is not given again,
/// and one that could not be shown (notifications off) is given once they are on.
public struct NotificationLedger: Codable, Equatable, Sendable {
    public struct Entry: Codable, Equatable, Sendable {
        public var series: Date
        public var givenThrough: Date
    }

    public private(set) var entries: [PlannedNotification.Kind: Entry] = [:]
    /// The last time notifications were seen allowed.
    public private(set) var lastAllowedAt: Date?

    public init() {}

    /// The system took these while notifications were allowed; series that are not planned any
    /// more are forgotten.
    public mutating func given(_ taken: [PlannedNotification], planned: [PlannedNotification], at now: Date) {
        lastAllowedAt = now
        let standing = Set(planned.map(\.kind))
        entries = entries.filter { standing.contains($0.key) }
        for item in taken {
            if let entry = entries[item.kind], entry.series == item.series {
                entries[item.kind]?.givenThrough = max(entry.givenThrough, item.occurrence)
            } else {
                entries[item.kind] = Entry(series: item.series, givenThrough: item.occurrence)
            }
        }
    }

    /// Notifications are not allowed: what was handed over since they were last seen allowed may
    /// never have been shown, so it counts as not given.
    public mutating func notAllowed() {
        let allowedUntil = lastAllowedAt ?? .distantPast
        entries = entries.mapValues { Entry(series: $0.series, givenThrough: min($0.givenThrough, allowedUntil)) }
    }

    func entry(_ kind: PlannedNotification.Kind, series: Date) -> Entry? {
        guard let entry = entries[kind], entry.series == series else { return nil }
        return entry
    }
}

public enum NotificationPlan {
    /// TestFlight builds stop launching 90 days after upload.
    public static let buildLifetime: TimeInterval = 90 * 86_400
    /// The test-build warning is due ten days ahead of that.
    public static let buildWarningAge: TimeInterval = 80 * 86_400
    /// How long before the sign-in ends it is announced.
    public static let signInWarning: TimeInterval = 7 * 86_400
    /// Occurrences of each series handed to the system ahead of time, so a notification repeats
    /// while nothing runs; six series of eight stay below the system's 64 pending requests.
    public static let ahead = 8

    /// The notifications to have pending now: for each series that stands, its latest occurrence
    /// already due, unless the ledger says it was given, and the next `ahead` occurrences.
    ///
    /// - Parameters:
    ///   - buildDate: when the installed build was made, `nil` for a build without one.
    ///   - signInEndsAt: when the sign-in ends, `nil` where the server does not state its length.
    ///   - setupStepAt: while setup is not through (no Start import yet), when its newest step was
    ///     completed: the setup reminder stands then, and nothing of the runs does.
    public static func plan(
        status: LocalStatus, now: Date, calendar: Calendar, ledger: NotificationLedger, buildDate: Date?,
        signInEndsAt: Date? = nil, setupStepAt: Date? = nil
    ) -> [PlannedNotification] {
        let values = PhoneState.Values.of(status, now: now, calendar: calendar)
        var planned: [PlannedNotification] = []

        func series(
            _ kind: PlannedNotification.Kind, _ state: PhoneState, from start: Date, until end: Date? = nil,
            values: PhoneState.Values = values
        ) {
            guard let notification = state.notification else { return }
            let every = status.notify.repeatEvery
            func at(_ index: Int) -> Date { start.addingTimeInterval(Double(index) * every) }
            func inside(_ date: Date) -> Bool { end.map { date < $0 } ?? true }
            var next = 0
            if start <= now {
                let latest = every > 0 ? Int((now.timeIntervalSince(start) / every).rounded(.down)) : 0
                next = latest + 1
                let due = at(latest)
                let given = ledger.entry(kind, series: start).map { due <= $0.givenThrough } ?? false
                if !given, inside(due) {
                    planned.append(item(kind, notification, nil, due, start, values))
                }
            }
            guard every > 0 || next == 0 else { return }
            for index in next..<(next + ahead) {
                let date = at(index)
                guard inside(date) else { break }
                planned.append(item(kind, notification, date, date, start, values))
                if every <= 0 { break }
            }
        }

        func item(
            _ kind: PlannedNotification.Kind, _ notification: PhoneState.Notification, _ fireAt: Date?,
            _ occurrence: Date, _ start: Date, _ values: PhoneState.Values
        ) -> PlannedNotification {
            // A day in the text is said as it reads when the notification shows.
            var shown = values
            shown.phoneDay = status.phoneClock.map { TextFormat.day($0, now: occurrence, calendar: calendar) }
            shown.sourceDay = status.sourceClock.map { TextFormat.day($0, now: occurrence, calendar: calendar) }
            return PlannedNotification(
                kind: kind, fireAt: fireAt, occurrence: occurrence, series: start,
                title: PhoneState.fill(notification.title, shown), body: PhoneState.fill(notification.body, shown))
        }

        if let step = setupStepAt {
            // A reminder needs its delay from the library's status; without one nothing is planned
            // rather than a reminder at every step.
            let after = status.notify.setupReminderAfter
            if after > 0 { series(.setupUnfinished, .setupUnfinished, from: step.addingTimeInterval(after)) }
        } else {
            if let at = status.notify.sourceStaleAt {
                let state: PhoneState = status.notify.sourceStale == .noNewBackup ? .noNewBackup : .importBehind
                series(.sourceStale, state, from: at)
            }
            if let at = status.notify.notRunningAt { series(.notRunning, .notRunning, from: at) }
            if let reason = status.notify.needsYou {
                series(.needsYou, PhoneState(reason), from: status.notify.needsYouAt ?? status.phoneClock ?? now)
            }
        }
        if let ends = signInEndsAt {
            var dated = values
            dated.ends = TextFormat.date(ends, calendar: calendar)
            series(
                .signInEnding, .signInEnding, from: ends.addingTimeInterval(-signInWarning), until: ends, values: dated)
        }
        if let buildDate {
            let ends = buildDate.addingTimeInterval(buildLifetime)
            var dated = values
            dated.ends = TextFormat.date(ends, calendar: calendar)
            series(
                .buildEnding, .buildEnding, from: buildDate.addingTimeInterval(buildWarningAge), until: ends,
                values: dated)
        }
        return planned
    }

    /// Of the notifications shown, by identifier, those that stopped being true under `plan`: of a
    /// series that does not stand any more, or of an earlier series of its kind, as a sign-in made
    /// again moves its end and a state that ended and began again starts anew.
    public static func outdated(shown identifiers: [String], plan: [PlannedNotification]) -> [String] {
        identifiers.filter { identifier in
            guard let dash = identifier.lastIndex(of: "-"),
                let kind = PlannedNotification.Kind(rawValue: String(identifier[..<dash])),
                let seconds = Int(identifier[identifier.index(after: dash)...]),
                let series = plan.first(where: { $0.kind == kind })?.series
            else { return true }
            return Date(timeIntervalSince1970: TimeInterval(seconds)) < series.addingTimeInterval(-1)
        }
    }

    /// Of the requests pending, by identifier, those to take back before `plan` is handed over:
    /// every one due later, which `plan` hands over anew, and of those due at once only the
    /// outdated. One due at once that the system has not shown yet is already counted given, so
    /// `plan` does not hand it over again, and taking it back would lose it.
    public static func withdrawn(
        pending identifiers: [String], dueAtOnce: Set<String>, plan: [PlannedNotification]
    ) -> [String] {
        let stale = Set(outdated(shown: identifiers.filter(dueAtOnce.contains), plan: plan))
        return identifiers.filter { !dueAtOnce.contains($0) || stale.contains($0) }
    }
}
