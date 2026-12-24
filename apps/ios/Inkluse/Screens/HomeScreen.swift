import InkluseKit
import SwiftUI
import UniformTypeIdentifiers

/// 4. Import / Status: progress while a run is active, with the screen kept on; otherwise the
/// status lines, the state the status is in with its sentence and buttons (spec/phone-states.json),
/// the app's own states below it, and the mobile-data switch.
struct HomeScreen: View {
    let environment: AppEnvironment
    @Bindable private var screen: ScreenState

    init(environment: AppEnvironment) {
        self.environment = environment
        screen = environment.screen
    }

    var body: some View {
        NavigationStack {
            ImportStatusView(environment: environment)
                .navigationTitle("Inkluse")
                .toolbar {
                    ToolbarItem(placement: .topBarLeading) {
                        Button("Help", systemImage: "questionmark.circle") { screen.showingHelp = true }
                            .accessibilityIdentifier("open-help")
                    }
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("Keys", systemImage: "key") { screen.showingKeys = true }
                            .accessibilityIdentifier("open-keys")
                    }
                }
                .navigationDestination(isPresented: $screen.showingKeys) {
                    KeysScreen(environment: environment)
                }
                .sheet(isPresented: $screen.showingHelp) { HelpSheet(screen: screen) }
        }
    }
}

private struct ImportStatusView: View {
    let environment: AppEnvironment
    @State private var signalBackupBytes: UInt64?
    @State private var storageBytes: UInt64?

    private var runs: RunController { environment.runs }

    var body: some View {
        Group {
            if case .importing(_, let progress) = runs.activity {
                RunningView(environment: environment, progress: progress)
            } else {
                StatusView(
                    environment: environment, signalBackupBytes: signalBackupBytes, storageBytes: storageBytes)
            }
        }
        .task(id: runs.isImporting) {
            runs.refreshStatus()
            let folder = environment.folders.sourceRoot
            let state = environment.folders.stateDir
            (signalBackupBytes, storageBytes) = await Task.detached {
                (AppFolders.size(of: folder), AppFolders.size(of: state))
            }.value
        }
    }
}

/// The screen while an import runs: large, calm, readable from across the desk, and on for as long
/// as the run lasts.
private struct RunningView: View {
    let environment: AppEnvironment
    let progress: RunController.Progress?

    var body: some View {
        VStack(spacing: 28) {
            Spacer()
            ZStack {
                Circle().stroke(.quaternary, lineWidth: 14)
                Circle()
                    .trim(from: 0, to: progress?.fraction ?? 0)
                    .stroke(.tint, style: StrokeStyle(lineWidth: 14, lineCap: .round))
                    .rotationEffect(.degrees(-90))
                    .animation(.easeInOut(duration: 0.6), value: progress?.fraction ?? 0)
                Text("\(Int(((progress?.fraction ?? 0) * 100).rounded(.down)))%")
                    .font(.system(size: 56, weight: .semibold, design: .rounded))
                    .monospacedDigit()
            }
            .frame(width: 220, height: 220)
            Text(ProgressText.line(progress))
                .font(.title3)
                .multilineTextAlignment(.center)
                .accessibilityIdentifier("import-progress")
            Spacer()
            MobileDataSwitch(environment: environment)
            Text(RunningText.keepOpen)
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .padding(28)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .accessibilityIdentifier("import-running")
    }
}

/// "Send media on mobile data", both ways, on the status screen and while a run shows. Turned off
/// during a run on mobile data, the run goes on without media.
private struct MobileDataSwitch: View {
    let environment: AppEnvironment

    var body: some View {
        Toggle(
            "Send media on mobile data",
            isOn: Binding(
                get: { environment.setup.progress.mediaOnMobileData },
                set: { on in
                    environment.setup.setMediaOnMobileData(on)
                    environment.runs.networkChanged()
                })
        )
        .accessibilityIdentifier("media-on-mobile-data")
    }
}

private struct StatusView: View {
    let environment: AppEnvironment
    let signalBackupBytes: UInt64?
    let storageBytes: UInt64?
    @State private var confirmingStartOver = false
    @State private var choosingFolder = false
    /// What became of the folder chosen under Choose Signal's folder.
    @State private var folderLine: String?

    var body: some View {
        let model = environment.statusScreen(signalBackupBytes: signalBackupBytes, storageBytes: storageBytes)
        List {
            Section {
                ForEach(model.lines, id: \.label) { line in
                    LabeledContent(line.label, value: line.value)
                }
            }
            .accessibilityIdentifier("status-lines")
            notice(model.shown, id: "status-sentence")
            if let folderLine {
                Section { Text(folderLine).accessibilityIdentifier("folder-line") }
            }
            ForEach(model.below, id: \.state) { notice($0, id: "status-\($0.state.rawValue)") }
            Section {
                MobileDataSwitch(environment: environment)
            } footer: {
                Text(
                    environment.setup.progress.mediaOnMobileData
                        ? "On: media goes up on mobile data too." : "Off: media goes up on Wi-Fi only.")
            }
            Section {
                ForEach(KeepRunning.lines, id: \.self) { Text($0) }
            } header: {
                Text("So the nightly runs go on")
            }
            .font(.footnote)
            .accessibilityIdentifier("keep-running")
            MessageLine(text: environment.setup.message)
        }
        // Presentations hang on the list, not on rows that come and go with the state.
        .confirmationDialog("Set up this phone again?", isPresented: $confirmingStartOver, titleVisibility: .visible) {
            Button("Set up again", role: .destructive) {
                environment.setup.confirmStartOver()
                Task { await environment.startOver() }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(SetupModel.startOverQuestion)
        }
        .fileImporter(isPresented: $choosingFolder, allowedContentTypes: [.folder]) { result in
            guard case .success(let url) = result else { return }
            if environment.folders.useOtherFolder(url), let name = environment.folders.otherFolderName {
                // A run shows whether the folder reads; the state changes only with it.
                folderLine = "Reading Signal's backup from \(name)."
                environment.startImportFromTap()
            } else {
                folderLine = AppFolders.notOpened
            }
        }
    }

    @ViewBuilder private func notice(_ notice: StatusScreen.Notice, id: String) -> some View {
        if notice.sentence != nil || !notice.buttons.isEmpty {
            Section {
                if let sentence = notice.sentence { Text(sentence).accessibilityIdentifier(id) }
                ForEach(notice.buttons, id: \.self) { button($0) }
            }
        }
    }

    @ViewBuilder private func button(_ button: PhoneButton) -> some View {
        switch button {
        case .archiveNow, .continueImport:
            Button(button.label) { environment.startImportFromTap() }
                .accessibilityIdentifier(button.rawValue)
        case .importAnyway:
            Button(button.label) { environment.startImportFromTap(pastBreaker: true) }
                .accessibilityIdentifier(button.rawValue)
        case .shareDiagnostic:
            if let diagnostic = environment.runs.diagnostic {
                ShareDiagnostic(diagnostic: diagnostic)
            }
        case .pasteArchiveKey:
            Button(button.label) {
                environment.screen.keysAct = KeysScreen.Act.rotated.rawValue
                environment.screen.showingKeys = true
            }
            .accessibilityIdentifier(button.rawValue)
        case .pasteRecoveryKey:
            Button(button.label) {
                environment.screen.keysAct = KeysScreen.Act.recoveryKey.rawValue
                environment.screen.showingKeys = true
            }
            .accessibilityIdentifier(button.rawValue)
        case .chooseFolder:
            Button(button.label) { choosingFolder = true }
                .accessibilityIdentifier(button.rawValue)
        case .signIn:
            Button(button.label) {
                if environment.runs.status.notify.needsYou == .signedOut {
                    Task { await environment.setup.signedOut() }
                } else {
                    environment.setup.signInAgain()
                }
            }
            .accessibilityIdentifier(button.rawValue)
        case .setUpAgain:
            Button(button.label) { confirmingStartOver = true }
                .accessibilityIdentifier(button.rawValue)
        case .turnOnNotifications:
            Button(button.label) {
                let quietly = environment.isFixtureRun
                Task {
                    await environment.notifications.turnOn(quietly: quietly)
                    await environment.applyNotifications()
                }
            }
            .accessibilityIdentifier(button.rawValue)
        case .keepRunning:
            // Android's pause of unused apps has no iPhone counterpart; no state here offers it.
            EmptyView()
        }
    }
}

/// What the running import says about leaving it.
enum RunningText {
    static let keepOpen =
        "Keep Inkluse open with the screen on, ideally on the charger. Do not swipe Inkluse away: that stops the import. Leaving the app or locking the phone may pause it until you come back."
}

/// What keeps iOS starting the nightly runs: said on the status screen and in the help.
enum KeepRunning {
    static let lines = [
        "Never swipe Inkluse away in the app switcher: iOS then starts no nightly run until you open Inkluse again.",
        "Turn off Offload Unused Apps (Settings → Apps → App Store): iOS may otherwise remove Inkluse when storage runs low, and the archive stops.",
    ]
}

/// Things to know, one line each, and where the app's licence and source are.
private struct HelpSheet: View {
    @Bindable var screen: ScreenState
    @Environment(\.dismiss) private var dismiss

    private let lines =
        KeepRunning.lines + [
            "Deleting the Inkluse app deletes Signal's backup folder with it. Signal's backup is a second copy of all media on the phone, shown as Inkluse's storage.",
            "Share diagnostic: \(PhoneText.diagnosticDestination)",
            "Changed Signal's recovery key? Paste the new one under Keys.",
            "A new phone: install Inkluse, sign in, paste the archive key, answer the one question about the old phone, choose the Inkluse folder in Signal again, paste Signal's recovery key.",
            "Redacting and purging are commands you run yourself in a terminal; the archive key never goes to anyone else.",
            "The archive key lives in the password manager you saved it in; move it before that account ends.",
        ]

    var body: some View {
        NavigationStack {
            List {
                Section {
                    ForEach(lines, id: \.self) { Text($0) }
                }
                Section {
                    Button("Licence, source and third-party notices") { screen.showingAbout = true }
                        .accessibilityIdentifier("open-about")
                }
            }
            .navigationTitle("Things to know")
            .navigationDestination(isPresented: $screen.showingAbout) { AboutScreen() }
            .toolbar { Button("Done") { dismiss() } }
        }
    }
}
