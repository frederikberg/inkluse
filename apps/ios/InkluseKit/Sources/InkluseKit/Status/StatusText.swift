import Foundation

/// Times, sizes and counts as the screens and notifications write them, in English.
public enum TextFormat {
    private static let weekdays = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]
    private static let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

    /// "today 03:52", "yesterday 03:31", "Tuesday 03:31" within the last week, "22 Dec 03:31", and
    /// with the year when it is not this one.
    public static func when(_ date: Date, now: Date, calendar: Calendar) -> String {
        let parts = calendar.dateComponents([.year, .month, .day, .hour, .minute, .weekday], from: date)
        let time = String(format: "%02d:%02d", parts.hour ?? 0, parts.minute ?? 0)
        let days =
            calendar.dateComponents([.day], from: calendar.startOfDay(for: date), to: calendar.startOfDay(for: now))
            .day ?? 0
        switch days {
        case 0: return "today \(time)"
        case 1: return "yesterday \(time)"
        case 2...6: return "\(weekdays[(parts.weekday ?? 1) - 1]) \(time)"
        default:
            let thisYear = calendar.component(.year, from: now)
            let day = "\(parts.day ?? 1) \(months[(parts.month ?? 1) - 1])"
            return parts.year == thisYear ? "\(day) \(time)" : "\(day) \(parts.year ?? thisYear) \(time)"
        }
    }

    /// "Tuesday", "yesterday", "22 Dec": a day in a sentence.
    public static func day(_ date: Date, now: Date, calendar: Calendar) -> String {
        let full = when(date, now: now, calendar: calendar)
        return String(full.split(separator: " ").dropLast().joined(separator: " "))
    }

    /// "22 Dec 2026".
    public static func date(_ date: Date, calendar: Calendar) -> String {
        let parts = calendar.dateComponents([.year, .month, .day], from: date)
        return "\(parts.day ?? 1) \(months[(parts.month ?? 1) - 1]) \(parts.year ?? 0)"
    }

    /// Two days in one form: "1 Nov to 3 Dec" within this year, "12 Mar 2016 to 3 Dec 2026"
    /// otherwise.
    public static func days(from first: Date, to last: Date, now: Date, calendar: Calendar) -> String {
        let thisYear = calendar.component(.year, from: now)
        let sameYear =
            calendar.component(.year, from: first) == thisYear && calendar.component(.year, from: last) == thisYear
        func day(_ date: Date) -> String {
            let parts = calendar.dateComponents([.year, .month, .day], from: date)
            let text = "\(parts.day ?? 1) \(months[(parts.month ?? 1) - 1])"
            return sameYear ? text : "\(text) \(parts.year ?? thisYear)"
        }
        return "\(day(first)) to \(day(last))"
    }

    /// Decimal units, one decimal below 100: "312 MB", "31.2 GB", "0 bytes".
    public static func bytes(_ count: UInt64) -> String {
        let units = ["bytes", "KB", "MB", "GB", "TB"]
        var value = Double(count)
        var unit = 0
        while value >= 1_000, unit < units.count - 1 {
            value /= 1_000
            unit += 1
        }
        if unit == 0 { return "\(count) bytes" }
        return value < 100
            ? "\(String(format: "%.1f", value)) \(units[unit])" : "\(Int(value.rounded())) \(units[unit])"
    }

    /// "1 message", "412,318 messages".
    public static func messages(_ value: UInt64) -> String {
        "\(count(value)) message\(value == 1 ? "" : "s")"
    }

    /// "1 item", "412 items": parts of Signal's backup, which are mostly but not only messages.
    public static func items(_ value: UInt64) -> String {
        "\(count(value)) item\(value == 1 ? "" : "s")"
    }

    /// "412,318".
    public static func count(_ value: UInt64) -> String {
        let digits = String(value)
        var out = ""
        for (index, character) in digits.enumerated() {
            if index > 0, (digits.count - index) % 3 == 0 { out.append(",") }
            out.append(character)
        }
        return out
    }
}

/// The status screen when no run is active: the lines of the health clocks, the state the
/// status is in with its sentence and buttons, and below it the states the app knows of itself.
public struct StatusScreen: Equatable, Sendable {
    public struct Line: Equatable, Sendable {
        public var label: String
        public var value: String
    }

    /// One state as the screen shows it: its sentence filled in, its buttons.
    public struct Notice: Equatable, Sendable {
        public var state: PhoneState
        public var sentence: String?
        public var buttons: [PhoneButton]

        init(_ state: PhoneState, _ values: PhoneState.Values) {
            self.state = state
            sentence = state.sentence.map { PhoneState.fill($0, values) }
            buttons = state.buttons
        }
    }

    public var lines: [Line]
    /// The state the status is in; `ok` has no sentence and offers Archive now.
    public var shown: Notice
    /// The app's own states that stand (sign-in or test build ending, notifications off), each
    /// below the shown one and never taking its buttons away.
    public var below: [Notice]

    /// The shown state's sentence.
    public var sentence: String? { shown.sentence }
    /// Every button on the screen, the shown state's first.
    public var buttons: [PhoneButton] { shown.buttons + below.flatMap(\.buttons) }
    /// Whether coming to the front starts an import.
    public var runsOnOpen: Bool { shown.state.onOpen }

    /// Which state a status is in, as spec/phone-states.md orders it: a reason only the person can
    /// end, then the last run's reason, then a stale phone clock, then a source clock gone stale
    /// because Signal wrote nothing newer. `lastOutcome` adds a run that failed before the library
    /// could remember why.
    public static func state(of status: LocalStatus, lastOutcome: RunOutcome?) -> PhoneState {
        if let reason = status.notify.needsYou { return PhoneState(reason) }
        if let reason = status.reason { return PhoneState(reason) }
        switch status.lastResult {
        case .cancelled: return .cancelled
        case .unfinished: return .budgetSpent
        default: break
        }
        if let outcome = lastOutcome, outcome.result == .failed, let reason = outcome.reason {
            return PhoneState(reason)
        }
        if let level = status.phoneClockLevel, level != .fresh { return .notRunning }
        if let level = status.sourceClockLevel, level != .fresh, status.notify.sourceStale == .noNewBackup {
            return .noNewBackup
        }
        return .ok
    }

    /// - Parameters:
    ///   - storageBytes: what Inkluse itself keeps on this phone (its state directory).
    ///   - signInEndsAt: when the sign-in ends, where the server states its length.
    ///   - buildDate: when this test build was made, `nil` for a build without one.
    ///   - notificationsAllowed: whether the system shows Inkluse's notifications.
    public static func make(
        status: LocalStatus, lastOutcome: RunOutcome?, signalBackupBytes: UInt64?, storageBytes: UInt64? = nil,
        signInEndsAt: Date? = nil, buildDate: Date? = nil, notificationsAllowed: Bool = true, now: Date,
        calendar: Calendar
    ) -> StatusScreen {
        var lines: [Line] = []
        lines.append(
            Line(
                label: "Archived up to",
                value: status.sourceClock.map {
                    "\(TextFormat.when($0, now: now, calendar: calendar)) (Signal's backup)"
                }
                    ?? "nothing yet"))
        if let phone = status.phoneClock {
            let result = status.lastResult.map(resultText) ?? "no result"
            lines.append(
                Line(label: "Last run", value: "\(TextFormat.when(phone, now: now, calendar: calendar)), \(result)"))
        } else if let result = status.lastResult {
            // A first import whose process ended before its first checkpoint.
            lines.append(Line(label: "Last run", value: resultText(result)))
        } else {
            lines.append(Line(label: "Last run", value: "none yet"))
        }
        let waiting = status.waiting
        var waitingText =
            "\(TextFormat.count(waiting.messages)) messages, \(TextFormat.bytes(waiting.mediaBytes)) of media"
        if waiting.forSignal, waiting.mediaBytes > 0 { waitingText += " (for Signal to finish)" }
        lines.append(Line(label: "Waiting", value: waitingText))
        if status.framesLeftOut > 0 {
            lines.append(
                Line(label: "Left out", value: "\(TextFormat.items(status.framesLeftOut)) this version could not read"))
        }
        if let storageBytes {
            lines.append(Line(label: "Inkluse on this phone", value: TextFormat.bytes(storageBytes)))
        }
        if let signalBackupBytes {
            lines.append(Line(label: "Signal's backup on this phone", value: TextFormat.bytes(signalBackupBytes)))
        }
        if let signInEndsAt {
            lines.append(
                Line(label: "Sign-in ends", value: "around \(TextFormat.date(signInEndsAt, calendar: calendar))"))
        }

        let values = PhoneState.Values.of(status, now: now, calendar: calendar)
        var below: [Notice] = []
        if let ends = signInEndsAt, ends.timeIntervalSince(now) < NotificationPlan.signInWarning {
            var dated = values
            dated.ends = TextFormat.date(ends, calendar: calendar)
            below.append(Notice(.signInEnding, dated))
        }
        if let built = buildDate, now >= built.addingTimeInterval(NotificationPlan.buildWarningAge) {
            var dated = values
            dated.ends = TextFormat.date(built.addingTimeInterval(NotificationPlan.buildLifetime), calendar: calendar)
            below.append(Notice(.buildEnding, dated))
        }
        if !notificationsAllowed { below.append(Notice(.notificationsOff, values)) }
        return StatusScreen(
            lines: lines, shown: Notice(state(of: status, lastOutcome: lastOutcome), values), below: below)
    }

    static func resultText(_ result: RunResult) -> String {
        switch result {
        case .ok: "ok"
        case .okMediaWaiting: "ok, media waiting"
        case .waiting: "waiting for Signal"
        case .unfinished: "not finished"
        case .cancelled: "stopped"
        case .failed: "failed"
        }
    }
}

/// The lines of the first look, before anything is uploaded.
public enum FirstLookText {
    public static func lines(_ look: FirstLook, now: Date, calendar: Calendar) -> [String] {
        var span = ""
        if let first = look.firstMessageAt {
            span = ", \(TextFormat.days(from: first, to: look.lastMessageAt ?? now, now: now, calendar: calendar))"
        }
        var lines = [
            "\(TextFormat.count(look.messages)) messages in \(TextFormat.count(look.chats)) chats\(span).",
            "\(TextFormat.count(look.attachments)) attachments, \(TextFormat.bytes(look.attachmentBytes))"
                + (look.attachmentsMissing > 0
                    ? "; \(TextFormat.count(look.attachmentsMissing)) are not on this phone (never downloaded, or offloaded by Signal)."
                    : "."),
            "Signal's backup uses \(TextFormat.bytes(look.signalBackupBytes)) on this phone.",
        ]
        if look.disappearingChats > 0 {
            lines.append(
                "Disappearing messages: \(TextFormat.count(look.disappearingChats)) chats, \(TextFormat.count(look.disappearingMessages)) messages."
            )
        }
        if let version = look.signalVersion { lines.append("Written by Signal \(version).") }
        return lines
    }

    /// The archive's room at the server against the attachments, `nil` where the server states no
    /// quota; `short` when the room left is smaller than the attachments.
    public static func room(_ look: FirstLook) -> (text: String, short: Bool)? {
        guard let room = look.archiveRoom else { return nil }
        let short = room.leftBytes < look.attachmentBytes
        let text = (short ? PhoneText.firstLookRoomShort : PhoneText.firstLookRoom)
            .replacingOccurrences(of: "{room_left}", with: TextFormat.bytes(room.leftBytes))
            .replacingOccurrences(of: "{attachment_bytes}", with: TextFormat.bytes(look.attachmentBytes))
        return (text, short)
    }
}

/// The live line of the Signal screen, from the newest check.
public enum SignalLine: Equatable, Sendable {
    case waitingForFirstBackup
    case stillWriting
    case firstLook(FirstLook)
    case failed(reason: RunReason?, diagnostic: String?)

    public static func from(_ outcome: RunOutcome) -> SignalLine {
        if let look = outcome.report.firstLook, outcome.result == .ok { return .firstLook(look) }
        switch outcome.reason {
        case .noBackup: return .waitingForFirstBackup
        case .signalStillWriting: return .stillWriting
        default: return .failed(reason: outcome.reason, diagnostic: outcome.diagnostic)
        }
    }

    public var text: String {
        switch self {
        case .waitingForFirstBackup: "Waiting for Signal's first backup…"
        case .stillWriting: "Signal is still writing its backup…"
        case .firstLook: "Signal's backup is complete."
        case .failed(let reason, _):
            reason.flatMap { PhoneState($0).sentence }.map { PhoneState.fill($0, .init()) }
                ?? "Signal's backup could not be read."
        }
    }
}

/// The progress line while an import runs.
public enum ProgressText {
    /// "Step 3 of 3: archiving media, 30% · 9.3 GB of 31.0 GB sent · about 2 h left at this speed".
    /// The percentage is of the step, which is why the step is named.
    public static func line(_ progress: RunController.Progress?) -> String {
        guard let progress else { return "Starting…" }
        let percent = Int((progress.fraction * 100).rounded(.down))
        let (phase, moved) =
            switch progress.phase {
            case .scanning: ("Step 1 of 3: reading Signal's backup", "read")
            case .text: ("Step 2 of 3: archiving messages", "sent")
            case .media: ("Step 3 of 3: archiving media", "sent")
            case .sealing: ("Finishing", "sent")
            }
        guard progress.phase != .sealing else { return "\(phase)…" }
        var line = "\(phase), \(percent)%"
        if progress.bytesTotal > 0 {
            line += " · \(TextFormat.bytes(progress.bytesSent)) of \(TextFormat.bytes(progress.bytesTotal)) \(moved)"
        }
        if let left = progress.secondsLeft { line += " · \(timeLeft(left))" }
        return line
    }

    /// "about 2 h left at this speed", in minutes under an hour.
    public static func timeLeft(_ seconds: Double) -> String {
        if seconds >= 3_600 {
            return "about \(Int((seconds / 3_600).rounded())) h left at this speed"
        }
        return "about \(max(1, Int((seconds / 60).rounded(.up)))) min left at this speed"
    }
}

/// How another device of the archive is described when the person is asked about it.
public enum DeviceText {
    /// "iPhone, last archived 3 days ago".
    public static func line(_ device: ArchiveDevice, now: Date, calendar: Calendar) -> String {
        var parts: [String] = []
        if let software = device.software {
            parts.append(software.split(separator: "(").last.map { String($0.dropLast()) } ?? software)
        } else {
            parts.append("A device added \(TextFormat.date(device.enrolledAt, calendar: calendar))")
        }
        if let last = device.lastCheckpointAt {
            let days = calendar.dateComponents([.day], from: last, to: now).day ?? 0
            parts.append(days == 0 ? "last archived today" : "last archived \(days) day\(days == 1 ? "" : "s") ago")
        } else {
            parts.append("never archived")
        }
        return parts.joined(separator: ", ")
    }

    /// What answering "Lost or stolen" does, asked before it is signed.
    public static let lostConsequence =
        "What it archived since its last finished run stops counting, and the archive gets a new key: every computer needs the new read key. This phone imports again what Signal still holds."
}
