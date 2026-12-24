import Foundation
import Observation

/// The live line of the Signal step: checks Signal's folder while it waits for a complete backup,
/// and stops at the first look or at a check that failed. A failed check is not repeated by
/// itself (it would fail the same way, reading Signal's backup each time); the person checks
/// again, or pastes another recovery key, which checks again.
@MainActor
@Observable
public final class SignalStep {
    /// The newest check's answer, `nil` before the first one.
    public private(set) var line: SignalLine?
    /// Counts the watches started, so a screen restarts its watch when the person asks again.
    public private(set) var attempt = 0

    private let check: @MainActor () async -> RunOutcome?
    private let pause: @Sendable () async throws -> Void

    /// `check` is one check, `nil` while another run is active or the keys are not there yet;
    /// `pause` is the wait between two checks.
    public init(
        check: @escaping @MainActor () async -> RunOutcome?,
        pause: @escaping @Sendable () async throws -> Void = { try await Task.sleep(for: .seconds(4)) }
    ) {
        self.check = check
        self.pause = pause
    }

    /// Checks until the first look or a failed check, or until the calling task is cancelled.
    public func watch() async {
        while !Task.isCancelled {
            if let outcome = await check() {
                // A watch the screen replaced (another key pasted) does not overwrite the line
                // with what the old key found.
                guard !Task.isCancelled else { return }
                let found = SignalLine.from(outcome)
                line = found
                guard Self.keepsChecking(found) else { return }
            }
            do { try await pause() } catch { return }
        }
    }

    /// Another watch from the start, after another recovery key or a tap on Check again.
    public func again() {
        line = nil
        attempt += 1
    }

    /// Waiting for Signal and Signal still writing change by themselves; a first look or a
    /// failure does not.
    public static func keepsChecking(_ line: SignalLine) -> Bool {
        switch line {
        case .waitingForFirstBackup, .stillWriting: true
        case .firstLook, .failed: false
        }
    }

    /// Until a check gave the first look, the recovery key can be pasted again: whether it is the
    /// right one only the check shows, and a wrong key can look like a backup not there yet.
    public var offersAnotherRecoveryKey: Bool {
        if case .firstLook = line { return false }
        return true
    }

    /// The failed check stopped the watch: offer Check again.
    public var stoppedOnFailure: Bool {
        if case .failed = line { return true }
        return false
    }

    /// The line as the Signal step says it. A wrong recovery key is put right here, on this
    /// screen, not under Keys as on the status screen.
    public var text: String {
        if case .failed(.wrongSignalKey, _) = line { return Self.wrongKeyHere }
        return (line ?? .waitingForFirstBackup).text
    }

    public static let wrongKeyHere =
        "Signal's backup does not open with this recovery key. Paste the one Signal shows under Settings → Backups → View recovery key."

    /// The newest check found that Signal's backup does not open with the recovery key pasted.
    public var recoveryKeyFailed: Bool {
        if case .failed(.wrongSignalKey, _) = line { return true }
        return false
    }

    /// What a failed check left to share. A wrong recovery key is the person's own slip, put
    /// right here; it has nothing to share.
    public var diagnostic: String? {
        if case .failed(let reason, let diagnostic) = line, reason != .wrongSignalKey { return diagnostic }
        return nil
    }
}
