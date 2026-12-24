import Foundation

// What the phone says and offers in every state of the status screen and the notifications, as
// spec/phone-states.json fixes it for both phones; `PhoneStatesTests` holds this file to it.
// Placeholders in braces are filled by `PhoneState.fill`.

/// A button of the status screen, by its key in the table.
public enum PhoneButton: String, Sendable, Equatable, CaseIterable {
    case archiveNow = "archive_now"
    case continueImport = "continue_import"
    case importAnyway = "import_anyway"
    case shareDiagnostic = "share_diagnostic"
    case pasteArchiveKey = "paste_archive_key"
    case pasteRecoveryKey = "paste_recovery_key"
    case chooseFolder = "choose_folder"
    case signIn = "sign_in"
    case setUpAgain = "set_up_again"
    case turnOnNotifications = "turn_on_notifications"
    case keepRunning = "keep_running"

    public var label: String {
        switch self {
        case .archiveNow: "Archive now"
        case .continueImport: "Continue import"
        case .importAnyway: "Import anyway"
        case .shareDiagnostic: "Share diagnostic"
        case .pasteArchiveKey: "Paste the archive key"
        case .pasteRecoveryKey: "Paste Signal's recovery key"
        case .chooseFolder: "Choose Signal's folder"
        case .signIn: "Sign in again"
        case .setUpAgain: "Set up this phone again"
        case .turnOnNotifications: "Turn on notifications"
        case .keepRunning: "Keep Inkluse running"
        }
    }

    /// Starts an import in front.
    public var startsRun: Bool { self == .archiveNow || self == .continueImport || self == .importAnyway }
}

/// A state of the status screen, by its key in the table.
public enum PhoneState: String, Sendable, Equatable, CaseIterable {
    case ok
    case notRunning = "not_running"
    case noNewBackup = "no_new_backup"
    case importBehind = "import_behind"
    case noBackup = "no_backup"
    case signalStillWriting = "signal_still_writing"
    case meteredNetwork = "metered_network"
    case cancelled
    case budgetSpent = "budget_spent"
    case budgetTooShort = "budget_too_short"
    case breaker
    case rotatedElsewhere = "rotated_elsewhere"
    case revoked
    case cannotReadFolder = "cannot_read_folder"
    case folderAccessLost = "folder_access_lost"
    case cannotReadWhileLocked = "cannot_read_while_locked"
    case wrongSignalKey = "wrong_signal_key"
    case signedOut = "signed_out"
    case vaultUnreachable = "vault_unreachable"
    case archiveFull = "archive_full"
    case vaultRefused = "vault_refused"
    case sourceChanged = "source_changed"
    case unreadableBackup = "unreadable_backup"
    case framesLeftOut = "frames_left_out"
    case storageFailed = "storage_failed"
    case invalidKey = "invalid_key"
    /// Setup was left before Start import: only a notification, from the newest setup step on.
    case setupUnfinished = "setup_unfinished"
    case signInEnding = "sign_in_ending"
    case buildEnding = "build_ending"
    case notificationsOff = "notifications_off"
    /// Android only: the system pauses apps that are not opened for months.
    case mayBePaused = "may_be_paused"

    /// When the state's notification is due.
    public enum Notify: String, Sendable, Equatable {
        /// From `notify.needsYouAt`, then every `notify.repeatEvery` while the status names it.
        case needsYou = "needs_you"
        /// From the clock's alarm time, then every `notify.repeatEvery` while it stays stale.
        case alarm
        /// From a time the app knows, then every `notify.repeatEvery` while it stands.
        case app
        case none
    }

    public struct Notification: Sendable, Equatable {
        public var title: String
        public var body: String
    }

    /// The state of a reason the library reports.
    public init(_ reason: RunReason) {
        switch reason {
        case .noBackup: self = .noBackup
        case .signalStillWriting: self = .signalStillWriting
        case .breaker: self = .breaker
        case .rotatedElsewhere: self = .rotatedElsewhere
        case .meteredNetwork: self = .meteredNetwork
        case .revoked: self = .revoked
        case .cannotReadFolder: self = .cannotReadFolder
        case .cannotReadWhileLocked: self = .cannotReadWhileLocked
        case .wrongSignalKey: self = .wrongSignalKey
        case .signedOut: self = .signedOut
        case .vaultUnreachable: self = .vaultUnreachable
        case .vaultRefused: self = .vaultRefused
        case .sourceChanged: self = .sourceChanged
        case .unreadableBackup: self = .unreadableBackup
        case .framesLeftOut: self = .framesLeftOut
        case .budgetTooShort: self = .budgetTooShort
        case .storageFailed: self = .storageFailed
        case .invalidKey: self = .invalidKey
        case .folderAccessLost: self = .folderAccessLost
        case .archiveFull: self = .archiveFull
        }
    }

    /// What the screen says, as the table writes it for iOS; placeholders unfilled.
    public var sentence: String? {
        switch self {
        case .ok, .importBehind, .setupUnfinished: nil
        case .notRunning:
            "Inkluse has not archived since {phone_day}. Tap Archive now, and leave the phone on the charger at night."
        case .noNewBackup:
            "Signal has not written a backup since {source_day}. In Signal: Settings → Backups, check that backups are on and tap Back Up Now."
        case .noBackup:
            "Signal has not written a backup yet. In Signal: Settings → Backups → On-Device Backups, then tap Back Up Now and stay in Signal until it is done."
        case .signalStillWriting:
            "Signal is still writing its backup. Keep Signal open until it says the backup is done; Inkluse archives the rest tonight, or now with Archive now."
        case .meteredNetwork:
            "Media waits for Wi-Fi. It goes up tonight on Wi-Fi and power, or now with Continue import once the phone is on Wi-Fi. To use mobile data, turn on Send media on mobile data."
        case .cancelled:
            "The import stopped before it was done. A first import needs Inkluse open: put the phone on the charger, open Inkluse and tap Continue import; it goes on while the screen is on. Later imports run at night."
        case .budgetSpent:
            "The import stopped before it was done. It continues tonight, or now with Continue import."
        case .budgetTooShort:
            "The nightly runs end before they get any further. Put the phone on the charger, open Inkluse and tap Continue import; it goes on while the screen is on."
        case .breaker:
            "{changed} of {known} archived messages look different in Signal's newest backup, more than usual. That usually means Signal changed something this version does not know yet: share the diagnostic. If Signal was updated recently and the messages look right in Signal, tap Import anyway."
        case .rotatedElsewhere:
            "The archive got a new key on another device. Paste the archive key to continue."
        case .revoked:
            "This phone is marked lost in the archive's device list and adds nothing more to it. Set it up again with the archive key to archive from it."
        case .cannotReadFolder:
            "Inkluse could not read Signal's backup folder. In Signal: Settings → Backups → On-Device Backups, choose On My iPhone → Inkluse as the folder again, then tap Continue import."
        case .folderAccessLost:
            "Inkluse may no longer read the folder Signal backs up to. Choose the folder again."
        case .cannotReadWhileLocked:
            "Signal's backup could not be read while the phone was locked. The next run tries again, or now with Continue import."
        case .wrongSignalKey:
            "Signal's backup does not open with the recovery key Inkluse has. Paste Signal's current recovery key; Signal shows it under Settings → Backups → View recovery key."
        case .signedOut:
            "This phone was signed out of the Inkluse server. Sign in again."
        case .vaultUnreachable:
            "The Inkluse server could not be reached. The import continues tonight, or now with Continue import."
        case .archiveFull:
            "The archive is full at the Inkluse server{room}. The server's operator can give it more room; then tap Continue import, or the import continues tonight."
        case .vaultRefused:
            "The Inkluse server refused what this phone sent. The next run tries again, or now with Continue import; if it stays, the server's log says why."
        case .sourceChanged:
            "Signal changed its backup while Inkluse read it. The import continues tonight, or now with Continue import."
        case .unreadableBackup:
            "Inkluse could not read Signal's backup: Signal may have changed its format. Share the diagnostic; it holds no messages, names or keys. An update of Inkluse that reads it continues from there."
        case .framesLeftOut:
            "{items} of Signal's backup could not be read and are left out of the archive; everything else is archived. Share the diagnostic; an update of Inkluse reads them from Signal's next backup."
        case .storageFailed:
            "Inkluse could not write its files on this phone, most likely because the storage is full. Free some space, then tap Continue import."
        case .invalidKey:
            "A key Inkluse keeps on this phone does not fit the archive. Set this phone up again with the archive key."
        case .signInEnding:
            "This phone's sign-in ends around {ends}. Sign in again now, so the nightly runs go on."
        case .buildEnding:
            "This test build of Inkluse stops working around {ends}. Open TestFlight and update Inkluse."
        case .notificationsOff:
            "Notifications are off for Inkluse, so it cannot tell you when the archive stops. Turn them on."
        case .mayBePaused:
            "Android pauses an app that is not opened for a few months, and Inkluse would stop archiving. Allow Inkluse to keep running."
        }
    }

    /// In the order shown.
    public var buttons: [PhoneButton] {
        switch self {
        case .ok, .notRunning, .noNewBackup, .noBackup, .signalStillWriting: [.archiveNow]
        case .importBehind, .buildEnding, .setupUnfinished: []
        case .meteredNetwork, .cancelled, .budgetSpent, .budgetTooShort, .cannotReadWhileLocked, .vaultUnreachable,
            .vaultRefused, .sourceChanged, .archiveFull:
            [.continueImport]
        case .breaker: [.shareDiagnostic, .importAnyway]
        case .rotatedElsewhere: [.pasteArchiveKey]
        case .revoked: [.setUpAgain]
        case .cannotReadFolder: [.chooseFolder, .continueImport, .shareDiagnostic]
        case .folderAccessLost: [.chooseFolder]
        case .wrongSignalKey: [.pasteRecoveryKey]
        case .signedOut, .signInEnding: [.signIn]
        case .unreadableBackup: [.shareDiagnostic]
        case .framesLeftOut: [.shareDiagnostic, .archiveNow]
        case .storageFailed: [.continueImport, .shareDiagnostic]
        case .invalidKey: [.setUpAgain, .shareDiagnostic]
        case .notificationsOff: [.turnOnNotifications]
        case .mayBePaused: [.keepRunning]
        }
    }

    /// The app starts an import when it comes to the front with no run active and this state
    /// shown.
    public var onOpen: Bool {
        switch self {
        case .notRunning, .noNewBackup, .noBackup, .signalStillWriting, .meteredNetwork, .cancelled, .budgetSpent,
            .budgetTooShort, .cannotReadFolder, .cannotReadWhileLocked, .vaultUnreachable, .vaultRefused,
            .sourceChanged, .storageFailed, .archiveFull:
            true
        case .ok, .importBehind, .breaker, .rotatedElsewhere, .revoked, .folderAccessLost, .wrongSignalKey, .signedOut,
            .unreadableBackup, .framesLeftOut, .invalidKey, .signInEnding, .buildEnding, .notificationsOff,
            .mayBePaused, .setupUnfinished:
            false
        }
    }

    public var notify: Notify {
        switch self {
        case .notRunning, .noNewBackup, .importBehind: .alarm
        case .budgetTooShort, .breaker, .rotatedElsewhere, .revoked, .cannotReadFolder, .folderAccessLost,
            .wrongSignalKey, .signedOut, .vaultRefused, .unreadableBackup, .framesLeftOut, .storageFailed, .invalidKey,
            .archiveFull:
            .needsYou
        case .signInEnding, .buildEnding, .mayBePaused, .setupUnfinished: .app
        case .ok, .noBackup, .signalStillWriting, .meteredNetwork, .cancelled, .budgetSpent, .cannotReadWhileLocked,
            .vaultUnreachable, .sourceChanged, .notificationsOff:
            .none
        }
    }

    /// Placeholders unfilled; `nil` exactly where `notify` is `.none`.
    public var notification: Notification? {
        switch self {
        case .notRunning:
            Notification(
                title: "Inkluse is not archiving",
                body: "Inkluse has not archived since {phone_day}. Open it to archive now.")
        case .noNewBackup:
            Notification(
                title: "Signal stopped making backups",
                body: "Signal has not written a backup since {source_day}. Open Signal → Settings → Backups.")
        case .importBehind:
            Notification(
                title: "Inkluse is behind Signal's backup",
                body:
                    "Inkluse has not archived Signal's backup since {source_day}. Open Inkluse to see why and continue."
            )
        case .budgetTooShort:
            Notification(
                title: "Inkluse needs the app open",
                body:
                    "The nightly runs end before they get any further. Open Inkluse on the charger to finish the import."
            )
        case .breaker:
            Notification(
                title: "Inkluse stopped before archiving",
                body: "Many archived messages look different in Signal's newest backup. Open Inkluse to decide.")
        case .rotatedElsewhere:
            Notification(
                title: "The archive got a new key",
                body: "The archive got a new key on another device. Open Inkluse and paste the archive key to continue."
            )
        case .revoked:
            Notification(
                title: "This phone no longer archives",
                body: "This phone is marked lost in the archive's device list. Open Inkluse to set it up again.")
        case .cannotReadFolder:
            Notification(
                title: "Inkluse cannot read Signal's backup",
                body: "Inkluse could not read Signal's backup folder. Open Inkluse to see what to choose again.")
        case .folderAccessLost:
            Notification(
                title: "Inkluse lost access to Signal's folder",
                body: "Inkluse may no longer read Signal's backup folder. Open Inkluse to choose it again.")
        case .wrongSignalKey:
            Notification(
                title: "Signal's recovery key changed",
                body:
                    "Signal's backup does not open with the recovery key Inkluse has. Open Inkluse to paste the current one."
            )
        case .signedOut:
            Notification(
                title: "Inkluse was signed out",
                body: "This phone was signed out of the Inkluse server. Open Inkluse to sign in again.")
        case .archiveFull:
            Notification(
                title: "The archive is full",
                body: "The Inkluse server has no more room for this archive{room}. Its operator can give it more.")
        case .vaultRefused:
            Notification(
                title: "The Inkluse server refused the import",
                body: "The Inkluse server refused what this phone sent. Open Inkluse to try again.")
        case .unreadableBackup:
            Notification(
                title: "Inkluse cannot read Signal's backup",
                body: "Signal's newest backup breaks a rule of Inkluse's reader. Open Inkluse to share the diagnostic.")
        case .framesLeftOut:
            Notification(
                title: "Inkluse left part of Signal's backup out",
                body: "{items} of Signal's backup could not be read. Open Inkluse to share the diagnostic.")
        case .storageFailed:
            Notification(
                title: "Inkluse cannot write on this phone",
                body:
                    "Inkluse could not write its files, most likely because the phone's storage is full. Free some space, then open Inkluse."
            )
        case .invalidKey:
            Notification(
                title: "Inkluse cannot use its keys",
                body: "A key Inkluse keeps on this phone does not fit the archive. Open Inkluse to set it up again.")
        case .setupUnfinished:
            Notification(
                title: "Inkluse is not set up yet",
                body: "Nothing is archived until setup is done. Open Inkluse to finish it.")
        case .signInEnding:
            Notification(
                title: "Sign in to Inkluse again soon",
                body: "This phone's sign-in ends around {ends}. Open Inkluse and sign in again before then.")
        case .buildEnding:
            Notification(
                title: "This test build ends soon",
                body: "This test build of Inkluse stops working around {ends}. Open TestFlight and update Inkluse.")
        case .mayBePaused:
            Notification(
                title: "Android may pause Inkluse",
                body:
                    "Android pauses apps that are not opened for months, and Inkluse would stop archiving. Open Inkluse to keep it running."
            )
        case .ok, .noBackup, .signalStillWriting, .meteredNetwork, .cancelled, .budgetSpent, .cannotReadWhileLocked,
            .vaultUnreachable, .sourceChanged, .notificationsOff:
            nil
        }
    }

    /// The values the placeholders take.
    public struct Values: Sendable, Equatable {
        public var phoneDay: String?
        public var sourceDay: String?
        public var ends: String?
        public var changed: String?
        public var known: String?
        public var items: String?
        /// " (12.4 GB of 50 GB)": what the server said of a full archive, with its leading space.
        public var room: String?

        public init(
            phoneDay: String? = nil, sourceDay: String? = nil, ends: String? = nil, changed: String? = nil,
            known: String? = nil, items: String? = nil, room: String? = nil
        ) {
            self.phoneDay = phoneDay
            self.sourceDay = sourceDay
            self.ends = ends
            self.changed = changed
            self.known = known
            self.items = items
            self.room = room
        }

        /// The values a status gives: the clocks' days, the breaker's counts, what is left out.
        public static func of(_ status: LocalStatus, now: Date, calendar: Calendar) -> Values {
            Values(
                phoneDay: status.phoneClock.map { TextFormat.day($0, now: now, calendar: calendar) },
                sourceDay: status.sourceClock.map { TextFormat.day($0, now: now, calendar: calendar) },
                changed: status.breaker.map { TextFormat.count($0.changed) },
                known: status.breaker.map { TextFormat.count($0.known) },
                items: TextFormat.items(status.framesLeftOut),
                room: status.archiveFull?.room.map {
                    " (\(TextFormat.bytes($0.usedBytes)) of \(TextFormat.bytes($0.quotaBytes)))"
                })
        }
    }

    /// `text` with its placeholders filled; one without a value reads as a plain word.
    public static func fill(_ text: String, _ values: Values) -> String {
        var out = text
        let pairs: [(String, String?, String)] = [
            ("{phone_day}", values.phoneDay, "a while"), ("{source_day}", values.sourceDay, "a while"),
            ("{ends}", values.ends, "soon"), ("{changed}", values.changed, "Many"), ("{known}", values.known, "the"),
            ("{items}", values.items, "Some items"), ("{room}", values.room, ""),
        ]
        for (key, value, fallback) in pairs { out = out.replacingOccurrences(of: key, with: value ?? fallback) }
        return out
    }
}

/// The table's texts outside its states.
public enum PhoneText {
    /// Under every Share diagnostic button: where a shared diagnostic goes.
    public static let diagnosticDestination =
        "Paste it into a new issue at https://github.com/frederikberg/inkluse/issues. It holds no messages, names or keys."

    /// The first look's line on the archive's room at the server, where the server states a quota.
    public static let firstLookRoom =
        "The archive has room for {room_left} more at the server; the attachments take {attachment_bytes}."
    /// Instead of `firstLookRoom` when the room left is smaller than the attachments.
    public static let firstLookRoomShort =
        "The archive has room for {room_left} more at the server, less than the {attachment_bytes} the attachments take: the import stops once it is full. The server's operator can give it more room before you start."
}
