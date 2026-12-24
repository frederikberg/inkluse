import InkluseKit
import SwiftUI
import UniformTypeIdentifiers

/// 3. Signal: the steps in Signal's own order, the paste field for Signal's recovery key, and a
/// live line that turns into the first look once Signal's backup is complete. Until then the
/// recovery key can be pasted again; a failed check stops and offers Check again and its
/// diagnostic.
struct SignalScreen: View {
    let environment: AppEnvironment
    @State private var hasKey: Bool
    @State private var showingFolderPicker = false
    /// The folder chosen outside Inkluse, by its name, `nil` while Inkluse reads its own.
    @State private var otherFolder: String?
    @State private var folderMessage: String?
    private var signal: SignalStep { environment.signalStep }

    init(environment: AppEnvironment) {
        self.environment = environment
        _hasKey = State(initialValue: environment.setup.hasSignalKey)
        _otherFolder = State(initialValue: environment.folders.otherFolderName)
    }

    var body: some View {
        SetupPage(title: "Signal") {
            if case .firstLook(let look) = signal.line {
                FirstLookView(environment: environment, look: look)
            } else {
                steps
                if hasKey {
                    liveLine
                    if signal.stoppedOnFailure {
                        Button("Check again") { signal.again() }
                            .accessibilityIdentifier("check-again")
                    }
                    if signal.offersAnotherRecoveryKey {
                        recoveryKeyField(prompt: "Pasted the wrong one? Paste Signal's recovery key again")
                    }
                } else {
                    recoveryKeyField(prompt: "5. Paste Signal's recovery key here")
                }
                MessageLine(text: environment.setup.message)
                if hasKey { NotificationsOffLine(environment: environment) }
                folderChoice
            }
        }
        .task(id: "\(hasKey)-\(signal.attempt)") {
            guard hasKey else { return }
            await signal.watch()
        }
        .fileImporter(isPresented: $showingFolderPicker, allowedContentTypes: [.folder]) { result in
            guard case .success(let url) = result else { return }
            if environment.folders.useOtherFolder(url) {
                otherFolder = environment.folders.otherFolderName
                folderMessage = nil
                signal.again()
            } else {
                folderMessage = AppFolders.notOpened
            }
        }
    }

    /// Where Inkluse reads Signal's backup, and the way to the other place.
    @ViewBuilder private var folderChoice: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let otherFolder {
                Text("Reading Signal's backup from \(otherFolder).")
                    .accessibilityIdentifier("other-folder")
                Button("Use On My iPhone → Inkluse instead") {
                    environment.folders.useOwnFolder()
                    self.otherFolder = nil
                    signal.again()
                }
                .accessibilityIdentifier("own-folder")
                Button("Choose another folder") { showingFolderPicker = true }
            } else {
                Button("Signal's backup is in another folder") { showingFolderPicker = true }
                    .accessibilityIdentifier("choose-other-folder")
            }
            MessageLine(text: folderMessage)
        }
        .font(.footnote)
    }

    private func recoveryKeyField(prompt: String) -> some View {
        SecretPasteField(environment: environment, prompt: prompt, accessibilityID: "paste-recovery-key") { text in
            guard environment.setup.pasteRecoveryKey(text) else { return false }
            if hasKey {
                signal.again()
            } else {
                hasKey = true
            }
            return true
        }
    }

    private var steps: some View {
        VStack(alignment: .leading, spacing: 14) {
            step(
                1,
                "In Signal: Settings → Backups → On-Device Backups. If Signal warns that \"Optimize Signal Storage\" is on: media it has offloaded will not be in the backup."
            )
            step(2, "As folder choose On My iPhone → Inkluse.")
            step(
                3,
                "Signal shows its recovery key and asks for it again: copy it, save it in your password manager, enter it in Signal. Already using Signal's backups? The key is under Settings → Backups → View recovery key."
            )
            step(4, "Tap Back Up Now and stay in Signal until it says the backup is done.")
            if hasKey {
                step(5, "Come back here.")
                if !signal.recoveryKeyFailed {
                    Text("Signal's recovery key is stored. It is checked once Signal's backup is complete.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .accessibilityIdentifier("recovery-key-stored")
                }
            }
        }
    }

    private func step(_ number: Int, _ text: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text("\(number).").font(.headline).monospacedDigit()
            Text(text)
        }
    }

    private var liveLine: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                if signal.stoppedOnFailure {
                    Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
                } else {
                    ProgressView()
                }
                Text(signal.text)
                    .accessibilityIdentifier("signal-live-line")
            }
            if let diagnostic = signal.diagnostic {
                ShareDiagnostic(diagnostic: diagnostic)
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary, in: RoundedRectangle(cornerRadius: 10))
    }
}

/// Share diagnostic, with where a shared diagnostic goes.
struct ShareDiagnostic: View {
    let diagnostic: String

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            ShareLink(PhoneButton.shareDiagnostic.label, item: diagnostic)
                .accessibilityIdentifier(PhoneButton.shareDiagnostic.rawValue)
            Text(PhoneText.diagnosticDestination)
                .font(.footnote)
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
                .accessibilityIdentifier("diagnostic-destination")
        }
    }
}

/// Everything after setup rests on notifications: while they are off, setup says so, with the
/// button that turns them on.
struct NotificationsOffLine: View {
    let environment: AppEnvironment

    var body: some View {
        if !environment.notifications.allowed, let sentence = PhoneState.notificationsOff.sentence {
            VStack(alignment: .leading, spacing: 8) {
                Text(sentence).accessibilityIdentifier("notifications-off")
                Button(PhoneButton.turnOnNotifications.label) {
                    let quietly = environment.isFixtureRun
                    Task { await environment.notifications.turnOn(quietly: quietly) }
                }
                .accessibilityIdentifier(PhoneButton.turnOnNotifications.rawValue)
            }
        }
    }
}

/// What the check found, with one button.
private struct FirstLookView: View {
    let environment: AppEnvironment
    let look: FirstLook
    @State private var skipDisappearing: Bool

    init(environment: AppEnvironment, look: FirstLook) {
        self.environment = environment
        self.look = look
        _skipDisappearing = State(initialValue: environment.setup.progress.skipDisappearing)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Here is what Signal's backup holds. Nothing has been uploaded yet.")
                .font(.headline)
            ForEach(FirstLookText.lines(look, now: Date(), calendar: .current), id: \.self) { line in
                Text(line)
            }
            .accessibilityIdentifier("first-look")
            if let room = FirstLookText.room(look) {
                Label {
                    Text(room.text)
                } icon: {
                    Image(systemName: room.short ? "exclamationmark.triangle" : "internaldrive")
                        .foregroundStyle(room.short ? .orange : .secondary)
                }
                .accessibilityIdentifier(room.short ? "first-look-room-short" : "first-look-room")
            }
            if look.disappearingChats > 0 {
                Toggle("Skip disappearing messages", isOn: $skipDisappearing)
                    .onChange(of: skipDisappearing) { _, skip in environment.setup.setSkipDisappearing(skip) }
                Text(skipDisappearing ? "They stay out of the archive." : "They are kept, marked as disappearing.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            Button {
                environment.setup.startFirstImport()
                environment.startImportFromTap()
            } label: {
                Text("Start import").frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .accessibilityIdentifier("start-import")
            NotificationsOffLine(environment: environment)
            Text(
                "Put the phone on the charger with Inkluse open; the screen stays on. It may take hours. Do not swipe Inkluse away meanwhile."
            )
            .font(.footnote)
            .foregroundStyle(.secondary)
        }
    }
}
