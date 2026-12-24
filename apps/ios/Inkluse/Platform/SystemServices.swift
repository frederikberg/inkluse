import Foundation
import InkluseKit
import LocalAuthentication
import Network
import Observation
import UIKit
import UniformTypeIdentifiers
import UserNotifications

/// Face ID or the passcode, before the read key is shown.
enum DeviceAuthentication {
    static func authenticate(reason: String) async -> Bool {
        let context = LAContext()
        do {
            return try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        } catch {
            return false
        }
    }
}

/// Copying a key: local to this phone (no Handoff to other devices) and gone from the clipboard
/// after `SchedulePolicy.pasteboardLifetime`.
@MainActor
enum Pasteboard {
    struct CopyRecord {
        let localOnly: Bool
        let expiresAt: Date
        let at: Date
    }

    /// The options of the newest copy, as they were handed to the pasteboard.
    private(set) static var lastCopy: CopyRecord?
    /// The pasteboard's change count right after this app's newest copy. Reading the count asks
    /// for no permission, and any other app writing the pasteboard moves it.
    private static var countAfterCopy: Int?

    static func copySecret(_ text: String) {
        let now = Date()
        let expiry = now.addingTimeInterval(SchedulePolicy.pasteboardLifetime)
        let options: [UIPasteboard.OptionsKey: Any] = [.localOnly: true, .expirationDate: expiry]
        UIPasteboard.general.setItems([[UTType.plainText.identifier: text]], options: options)
        countAfterCopy = UIPasteboard.general.changeCount
        lastCopy = CopyRecord(localOnly: options[.localOnly] as? Bool ?? false, expiresAt: expiry, at: now)
    }

    /// The pasteboard still holds this app's own copy: nothing else wrote it since.
    static var ownCopyIsCurrent: Bool {
        countAfterCopy == UIPasteboard.general.changeCount
    }

    /// After a secret was pasted and accepted, nothing of it stays on the clipboard.
    static func clearAfterPaste() {
        UIPasteboard.general.items = []
    }
}

/// Local notifications, exactly as `NotificationPlan` says; the previous ones are replaced. What the
/// system took while notifications were allowed is kept in a ledger, so nothing is given twice and
/// what could not be shown is given once they are on.
@MainActor
@Observable
final class NotificationScheduler {
    private let center = UNUserNotificationCenter.current()
    private static let ledgerKey = "notificationLedger"
    private static let buildKey = "notificationsPlannedForBuild"

    /// Whether the system shows Inkluse's notifications; taken as yes until first read.
    private(set) var allowed = true
    /// The permission was never asked for, so the system can still prompt.
    private(set) var undecided = false
    /// When permission was last asked for, and after how many seconds the system answered (`nil`
    /// while it has not).
    private(set) var authorizationAskedAt: Date?
    private(set) var authorizationSeconds: Double?
    /// The plan being applied; the next waits for it, so one occurrence is never handed over twice.
    @ObservationIgnored private var applying: Task<Void, Never>?

    var ledger: NotificationLedger {
        get {
            UserDefaults.standard.data(forKey: Self.ledgerKey)
                .flatMap { try? JSONDecoder().decode(NotificationLedger.self, from: $0) } ?? NotificationLedger()
        }
        set { UserDefaults.standard.set(try? JSONEncoder().encode(newValue), forKey: Self.ledgerKey) }
    }

    /// Reads the permission as it stands now.
    @discardableResult
    func refreshAllowed() async -> Bool {
        let center = self.center
        let status = await withCheckedContinuation { continuation in
            center.getNotificationSettings { continuation.resume(returning: $0.authorizationStatus) }
        }
        allowed = [.authorized, .provisional, .ephemeral].contains(status)
        undecided = status == .notDetermined
        return allowed
    }

    /// `quietly` asks for provisional permission, which shows no prompt: fixture runs use it so
    /// no system alert covers the screen. The answer comes when the system (or the person, at a
    /// prompt) gives it, which can take long: nothing a person does waits for it.
    func requestAuthorization(quietly: Bool = false) async {
        let options: UNAuthorizationOptions = quietly ? [.alert, .sound, .provisional] : [.alert, .sound]
        let asked = Date()
        authorizationAskedAt = asked
        authorizationSeconds = nil
        _ = try? await center.requestAuthorization(options: options)
        authorizationSeconds = Date().timeIntervalSince(asked)
        await refreshAllowed()
        #if DEBUG
            DebugLogBuffer.shared.append(
                .info, "notifications",
                "authorization answered after \(String(format: "%.1f", authorizationSeconds ?? 0)) s")
        #endif
    }

    /// "Turn on notifications": the system's prompt while it can still ask, otherwise Inkluse's
    /// notification settings.
    func turnOn(quietly: Bool) async {
        await refreshAllowed()
        if undecided {
            await requestAuthorization(quietly: quietly)
        } else if !allowed, let url = URL(string: UIApplication.openNotificationSettingsURLString) {
            _ = await UIApplication.shared.open(url)
        }
    }

    /// `setupStepAt`: while setup is not through, when its newest step was completed.
    func apply(status: LocalStatus, now: Date, buildDate: Date?, signInEndsAt: Date?, setupStepAt: Date?) async {
        let previous = applying
        let task = Task { @MainActor in
            await previous?.value
            await self.applyNow(
                status: status, now: now, buildDate: buildDate, signInEndsAt: signInEndsAt, setupStepAt: setupStepAt)
        }
        applying = task
        await task.value
    }

    private func applyNow(
        status: LocalStatus, now: Date, buildDate: Date?, signInEndsAt: Date?, setupStepAt: Date?
    ) async {
        let allowed = await refreshAllowed()
        var ledger = self.ledger
        let plan = NotificationPlan.plan(
            status: status, now: now, calendar: .current, ledger: ledger, buildDate: buildDate,
            signInEndsAt: signInEndsAt, setupStepAt: setupStepAt)
        // A request due at once fires a second after it was handed over; a plan applied again
        // within that second keeps it, as it keeps one already shown, while its series stands.
        let pending = await self.pending()
        let withdrawn = NotificationPlan.withdrawn(
            pending: pending.map(\.id), dueAtOnce: Set(pending.filter { $0.fireAt == nil }.map(\.id)), plan: plan)
        center.removePendingNotificationRequests(withIdentifiers: withdrawn)
        // A notification already shown stops being true once its series no longer stands as it did.
        let shown = await delivered().map(\.id)
        let outdated = NotificationPlan.outdated(shown: shown, plan: plan)
        center.removeDeliveredNotifications(withIdentifiers: outdated)
        #if DEBUG
            DebugLogBuffer.shared.append(
                .info, "notifications",
                "plan: allowed \(allowed), at once \(plan.filter { $0.fireAt == nil }.map(\.identifier)), "
                    + "kept pending \(Set(pending.map(\.id)).subtracting(withdrawn).sorted()), "
                    + "shown \(shown.sorted()), taken back \(outdated.sorted())")
        #endif
        var taken: [PlannedNotification] = []
        for item in plan {
            let content = UNMutableNotificationContent()
            content.title = item.title
            content.body = item.body
            // A calendar trigger for a time, so the pending request reports that exact time back.
            let trigger: UNNotificationTrigger =
                if let at = item.fireAt, at.timeIntervalSince(now) > 1 {
                    UNCalendarNotificationTrigger(
                        dateMatching: Calendar.current.dateComponents(
                            [.year, .month, .day, .hour, .minute, .second], from: at),
                        repeats: false)
                } else {
                    UNTimeIntervalNotificationTrigger(timeInterval: 1, repeats: false)
                }
            do {
                try await center.add(
                    UNNotificationRequest(identifier: item.identifier, content: content, trigger: trigger))
                taken.append(item)
            } catch {
                #if DEBUG
                    DebugLogBuffer.shared.append(.info, "notifications", "not taken: \(item.identifier)")
                #endif
            }
        }
        if allowed {
            ledger.given(taken, planned: plan, at: now)
        } else {
            ledger.notAllowed()
        }
        self.ledger = ledger
        UserDefaults.standard.set(buildDate?.timeIntervalSince1970, forKey: Self.buildKey)
    }

    /// At every launch, before anything else plans: an update brings another build, whose "test
    /// build ends soon" replaces the old build's, pending or shown.
    func forgetOtherBuild(_ buildDate: Date?) async {
        let planned = UserDefaults.standard.object(forKey: Self.buildKey) as? Double
        guard planned != buildDate?.timeIntervalSince1970 else { return }
        let kind = PlannedNotification.Kind.buildEnding.rawValue
        let pending = await pending().map(\.id).filter { $0.hasPrefix(kind) }
        center.removePendingNotificationRequests(withIdentifiers: pending)
        await removeDelivered(.buildEnding)
    }

    private func removeDelivered(_ kind: PlannedNotification.Kind) async {
        let shown = await delivered().map(\.id).filter { $0.hasPrefix(kind.rawValue) }
        center.removeDeliveredNotifications(withIdentifiers: shown)
    }

    struct Pending: Sendable {
        let id: String
        let fireAt: Date?
        let title: String
        let body: String
    }

    /// For the debug bridge: what is pending, and when each fires.
    func pending() async -> [Pending] {
        await withCheckedContinuation { continuation in
            center.getPendingNotificationRequests { requests in
                continuation.resume(
                    returning: requests.map {
                        Pending(
                            id: $0.identifier,
                            fireAt: ($0.trigger as? UNCalendarNotificationTrigger)?.nextTriggerDate(),
                            title: $0.content.title, body: $0.content.body)
                    })
            }
        }
    }

    /// For the debug bridge: what was shown already (a needs-you notification fires at once).
    func delivered() async -> [Pending] {
        await withCheckedContinuation { continuation in
            center.getDeliveredNotifications { notifications in
                continuation.resume(
                    returning: notifications.map {
                        Pending(
                            id: $0.request.identifier, fireAt: $0.date, title: $0.request.content.title,
                            body: $0.request.content.body)
                    })
            }
        }
    }
}

/// Notifications that fire while the app is open: into Notification Center, without a banner over
/// the screen that already says the same. Without a delegate the system drops them, and a
/// needs-you notification would be gone by the time the person leaves the app.
///
/// The completion-handler form, answered on the main queue: the `async` form returns on a pool
/// thread, and UIKit asserts its handling of the answer is on the main thread.
final class NotificationPresenter: NSObject, UNUserNotificationCenterDelegate {
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        nonisolated(unsafe) let completion = completionHandler
        DispatchQueue.main.async { completion([.list]) }
    }
}

/// The date the installed build was made, from the build setting the release lane sets.
enum BuildInfo {
    static var buildDate: Date? {
        #if DEBUG
            if let seconds = FixtureLaunch.buildDate() { return Date(timeIntervalSince1970: seconds) }
        #endif
        guard let text = Bundle.main.object(forInfoDictionaryKey: "InkluseBuildDate") as? String,
            let seconds = TimeInterval(text)
        else { return nil }
        return Date(timeIntervalSince1970: seconds)
    }

    /// The model name ("iPhone"), never the name a person gave the phone.
    static var deviceModel: String { UIDevice.current.model }

    static var software: String {
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0"
        return "Inkluse for iPhone \(version) (\(UIDevice.current.model))"
    }
}

/// Whether the network in use is metered (mobile data, a personal hotspot, Low Data Mode): media
/// waits for another network then, unless the person allowed mobile data. Until the system has
/// said, the network counts as metered.
final class NetworkWatch: @unchecked Sendable {
    private let monitor = NWPathMonitor()
    private let lock = NSLock()
    private var metered: Bool?
    private var changed: (@MainActor @Sendable () -> Void)?

    /// `start` false keeps the system's answer out (a debug launch that plays an unknown network).
    init(start: Bool = true) {
        monitor.pathUpdateHandler = { [weak self] path in self?.set(metered: path.isExpensive || path.isConstrained) }
        if start { monitor.start(queue: DispatchQueue(label: "inkluse.network")) }
    }

    var isMetered: Bool { lock.withLock { metered ?? true } }
    var isKnown: Bool { lock.withLock { metered != nil } }

    /// Called on the main actor whenever the answer changes.
    func onChange(_ handler: @escaping @MainActor @Sendable () -> Void) { lock.withLock { changed = handler } }

    func set(metered value: Bool) {
        let handler = lock.withLock { () -> (@MainActor @Sendable () -> Void)? in
            guard metered != value else { return nil }
            metered = value
            return changed
        }
        if let handler { Task { @MainActor in handler() } }
    }
}
