import BackgroundTasks
import Foundation
import InkluseKit
import UIKit

/// What a background task handler needs of the system's task, so the handlers can also be called
/// directly (the debug bridge does) with a stand-in.
@MainActor
protocol BackgroundTaskHandle: AnyObject, Sendable {
    var expirationHandler: (@Sendable () -> Void)? { get set }
    func setTaskCompleted(success: Bool)
    /// Progress for the system's own display of a continued task; ignored by the nightly task.
    func report(fraction: Double, subtitle: String)
}

/// The two background tasks. Both run through `RunController`, so they can never start a second
/// run beside one already active.
///
/// - Continued processing: submitted on the tap on Start import or Continue import. If the
///   system grants it, the run keeps going when the person leaves the app; the system shows its
///   progress and the person can stop it there. If it is not granted, nothing changes: the screen
///   stays on while the app is in front, and leaving it stops the run cleanly.
/// - Nightly: one processing task needing network and power, submitted again after every run.
///
/// When the system ends either task, the run stops (the library's `expire`, which closes with a
/// checkpoint) only if the app is not in front; in front, with the screen on, the task is
/// finished and the run goes on, as a run without a task does until the app leaves the front.
@MainActor
final class BackgroundRuns {
    struct Record: Sendable {
        var kind: String
        var started: Bool
        var expired: Bool
        var completedSuccess: Bool?
        var cancelSeconds: Double?
        var result: String?
        /// The system ended the task with the app in front, and the run went on.
        var keptInFront = false
    }

    private let runs: RunController
    private let readyForRuns: @MainActor () -> Bool
    /// The continued task attached to the active run, if the system granted one.
    private(set) var continued: (any BackgroundTaskHandle)?
    /// The nightly task the active run belongs to.
    private(set) var nightly: (any BackgroundTaskHandle)?
    /// Whether the app is in front; the debug bridge plays the other case through it.
    var appIsActive: @MainActor () -> Bool = { UIApplication.shared.applicationState == .active }
    private(set) var lastRecord: Record?
    private(set) var lastSubmitError: String?
    private(set) var nightlySubmitted: Date?

    init(runs: RunController, readyForRuns: @escaping @MainActor () -> Bool) {
        self.runs = runs
        self.readyForRuns = readyForRuns
    }

    /// Before the app finishes launching: the nightly task's handler.
    func registerAtLaunch() {
        BGTaskScheduler.shared.register(forTaskWithIdentifier: SchedulePolicy.nightlyIdentifier, using: .main) { task in
            MainActor.assumeIsolated {
                self.handleNightly(SystemTask(task))
            }
        }
    }

    func submitNightly() {
        guard readyForRuns() else { return }
        let request = BGProcessingTaskRequest(identifier: SchedulePolicy.nightlyIdentifier)
        request.requiresNetworkConnectivity = true
        request.requiresExternalPower = true
        request.earliestBeginDate = SchedulePolicy.nightlyEarliestBegin(after: Date(), calendar: .current)
        do {
            try BGTaskScheduler.shared.submit(request)
            nightlySubmitted = request.earliestBeginDate
        } catch {
            lastSubmitError = "nightly: \(error.localizedDescription)"
        }
    }

    /// Asks for a continued-processing task for the run just started from a tap.
    func submitContinued() {
        let identifier = SchedulePolicy.continuedIdentifierPrefix + UUID().uuidString
        BGTaskScheduler.shared.register(forTaskWithIdentifier: identifier, using: .main) { task in
            MainActor.assumeIsolated {
                self.handleContinued(SystemTask(task))
            }
        }
        let request = BGContinuedProcessingTaskRequest(
            identifier: identifier, title: "Archiving Signal's backup", subtitle: "Starting…")
        // Only now or not at all: the run itself has already started in the foreground.
        request.strategy = .fail
        do {
            try BGTaskScheduler.shared.submit(request)
        } catch {
            lastSubmitError = "continued: \(error.localizedDescription)"
        }
    }

    func handleContinued(_ task: any BackgroundTaskHandle) {
        var record = Record(kind: "continued", started: runs.isImporting, expired: false)
        lastRecord = record
        guard runs.isImporting else {
            // The run ended before the system got to it.
            task.setTaskCompleted(success: true)
            record.completedSuccess = true
            lastRecord = record
            return
        }
        continued = task
        task.expirationHandler = { Task { @MainActor in self.systemEnded(task) } }
        Task {
            while runs.isImporting {
                if case .importing(_, let progress) = runs.activity {
                    task.report(fraction: progress?.fraction ?? 0, subtitle: ProgressText.line(progress))
                }
                try? await Task.sleep(for: .seconds(1))
            }
            let outcome = runs.lastOutcome
            self.lastRecord?.cancelSeconds = runs.lastCancelSeconds
            self.lastRecord?.result = outcome?.result.rawValue
            // A task finished at its expiration is not finished again.
            guard self.continued === task else { return }
            let success = outcome.map { $0.result == .ok || $0.result == .okMediaWaiting } ?? false
            task.setTaskCompleted(success: success)
            self.continued = nil
            self.lastRecord?.completedSuccess = success
        }
    }

    func handleNightly(_ task: any BackgroundTaskHandle) {
        lastRecord = Record(kind: "nightly", started: false, expired: false)
        task.expirationHandler = { Task { @MainActor in self.systemEnded(task) } }
        Task {
            let started = readyForRuns() && runs.startImport(trigger: .nightly)
            self.lastRecord?.started = started
            if started { self.nightly = task }
            let outcome = await runs.waitUntilIdle()
            self.lastRecord?.cancelSeconds = runs.lastCancelSeconds
            self.lastRecord?.result = outcome?.result.rawValue
            if !started || self.nightly === task {
                let success = outcome.map { $0.result != .failed && $0.result != .cancelled } ?? true
                task.setTaskCompleted(success: success)
                self.nightly = nil
                self.lastRecord?.completedSuccess = success
            }
            submitNightly()
        }
    }

    /// The system ended the time it granted `task`. Out of the front the run stops: the library's
    /// `expire`, so runs that keep ending before they get further ask for the app. In front the
    /// screen is on and the run goes on; the task, which the system will not extend, is finished.
    private func systemEnded(_ task: any BackgroundTaskHandle) {
        lastRecord?.expired = true
        guard appIsActive(), runs.isImporting else {
            runs.expire()
            return
        }
        lastRecord?.keptInFront = true
        if continued === task { continued = nil }
        if nightly === task { nightly = nil }
        task.setTaskCompleted(success: true)
        lastRecord?.completedSuccess = true
    }

    /// The app left the screen while a run is active and no background task holds it: stop the
    /// run cleanly in the seconds the system gives a leaving app.
    func appWentToBackground() {
        guard runs.isImporting, continued == nil, nightly == nil else { return }
        let grant = LeavingGrant()
        grant.identifier = UIApplication.shared.beginBackgroundTask(withName: "Stopping the import") { grant.end() }
        runs.cancel()
        Task {
            _ = await runs.waitUntilIdle()
            grant.end()
        }
    }
}

/// The few seconds a leaving app may still run, ended exactly once.
@MainActor
private final class LeavingGrant {
    var identifier = UIBackgroundTaskIdentifier.invalid

    func end() {
        guard identifier != .invalid else { return }
        UIApplication.shared.endBackgroundTask(identifier)
        identifier = .invalid
    }
}

/// The system's task behind `BackgroundTaskHandle`.
@MainActor
private final class SystemTask: BackgroundTaskHandle {
    private let task: BGTask

    init(_ task: BGTask) { self.task = task }

    var expirationHandler: (@Sendable () -> Void)? {
        get { nil }
        set { task.expirationHandler = newValue }
    }

    func setTaskCompleted(success: Bool) { task.setTaskCompleted(success: success) }

    func report(fraction: Double, subtitle: String) {
        guard let continued = task as? BGContinuedProcessingTask else { return }
        continued.progress.totalUnitCount = 1_000
        continued.progress.completedUnitCount = Int64(fraction * 1_000)
        continued.updateTitle(continued.title, subtitle: subtitle)
    }
}

/// A stand-in for the system's task: the debug bridge calls the handlers with it, then plays the
/// expiration, the way the system would.
@MainActor
final class StandInTask: BackgroundTaskHandle {
    var expirationHandler: (@Sendable () -> Void)?
    private(set) var completed: Bool?
    private(set) var reports = 0

    func setTaskCompleted(success: Bool) { completed = success }
    func report(fraction: Double, subtitle: String) { reports += 1 }

    func expire() {
        let handler = expirationHandler
        expirationHandler = nil
        handler?()
    }
}
