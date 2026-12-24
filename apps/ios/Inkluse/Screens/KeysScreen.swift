import InkluseKit
import SwiftUI

/// 5. Keys: the read key for a computer, a new read key, the devices, a rotation made elsewhere, a
/// changed Signal recovery key. One act is open at a time, so at most one paste field is on screen.
struct KeysScreen: View {
    enum Act: String, CaseIterable, Identifiable {
        case newReadKey, devices, rotated, recoveryKey
        var id: String { rawValue }

        var title: String {
            switch self {
            case .newReadKey: "New read key"
            case .devices: "Devices"
            case .rotated: "Another device changed the archive's key"
            case .recoveryKey: "Signal's recovery key changed"
            }
        }

        var explanation: String {
            switch self {
            case .newReadKey:
                "Makes a new read key, for when the old one may have leaked. The old one keeps reading what was written before, nothing after. Paste the archive key to go on."
            case .devices: "The devices of this archive. Paste the archive key to see them."
            case .rotated: "Another device gave the archive a new key. Paste the archive key to continue here."
            case .recoveryKey: "Paste Signal's new recovery key."
            }
        }
    }

    let environment: AppEnvironment
    @State private var open: Act?
    private var keys: KeysModel { environment.keys }

    var body: some View {
        List {
            Section("Read key for your computer") {
                if let readKey = keys.revealedReadKey {
                    KeyBox(key: readKey, accessibilityID: "read-key")
                    Button("Hide") { keys.hideReadKey() }
                } else {
                    Button("Show the read key") { Task { await keys.revealReadKey() } }
                        .accessibilityIdentifier("reveal-read-key")
                    Text(
                        "Shown after Face ID or the passcode. Put it into your password manager to carry it to the computer."
                    )
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                }
            }
            ForEach(Act.allCases) { act in
                Section {
                    if act == .newReadKey, !keys.offersNewGeneration {
                        Text(act.title).foregroundStyle(.secondary)
                        Text(KeysModel.waitForRun).font(.footnote).foregroundStyle(.secondary)
                            .accessibilityIdentifier("keys-newReadKey-waits")
                    } else if open == act {
                        Text(act.explanation).font(.callout)
                        actContent(act)
                        if keys.busy {
                            HStack(spacing: 10) {
                                ProgressView()
                                Text(act == .newReadKey ? "Making a new read key. This takes a moment…" : "One moment…")
                            }
                            .accessibilityIdentifier("keys-busy")
                        }
                    } else {
                        Button(act.title) { open = act }
                            .accessibilityIdentifier("keys-\(act.rawValue)")
                    }
                }
            }
            if keys.done != nil || keys.message != nil {
                Section {
                    if let done = keys.done {
                        Label(done, systemImage: "checkmark.circle").accessibilityIdentifier("keys-done")
                    }
                    MessageLine(text: keys.message)
                }
            }
        }
        .navigationTitle("Keys")
        .confirmationDialog(
            keys.pendingAnswer?.action == .revoke ? "Lost or stolen?" : "Not in use any more?",
            isPresented: Binding(get: { keys.pendingAnswer != nil }, set: { if !$0 { keys.cancelAnswer() } }),
            titleVisibility: .visible, presenting: keys.pendingAnswer
        ) { pending in
            Button(pending.action == .revoke ? "Revoke this device" : "Stop watching it", role: .destructive) {
                Task { await keys.confirmAnswer(pending) }
            }
            Button("Cancel", role: .cancel) { keys.cancelAnswer() }
        } message: { pending in
            Text(pending.question)
        }
        .onAppear {
            environment.screen.current = .keys
            if let act = environment.screen.keysAct.flatMap(Act.init(rawValue:)) { open = act }
            environment.screen.keysAct = nil
        }
        .onDisappear {
            keys.leave()
            environment.screen.current = .importStatus
        }
    }

    @ViewBuilder private func actContent(_ act: Act) -> some View {
        switch act {
        case .newReadKey:
            archiveKeyField("keys-new-read-key-paste") { await keys.newReadKey(archiveKey: $0) }
        case .rotated:
            archiveKeyField("keys-rotated-paste") { await keys.archiveWasRotated(archiveKey: $0) }
        case .recoveryKey:
            SecretPasteField(
                environment: environment, prompt: "Signal's recovery key", accessibilityID: "keys-recovery-paste"
            ) {
                keys.recoveryKeyChanged($0)
            }
        case .devices:
            if let state = keys.devices {
                Text(state.summaryLine).font(.footnote)
                ForEach(state.devices) { device in
                    DeviceRow(environment: environment, device: device)
                }
            } else {
                archiveKeyField("keys-devices-paste") { await keys.loadDevices(archiveKey: $0) }
            }
        }
    }

    private func archiveKeyField(_ id: String, accept: @escaping @MainActor (String) async -> Bool) -> some View {
        SecretPasteField(environment: environment, prompt: "Archive key", accessibilityID: id, accept: accept)
    }
}

private struct DeviceRow: View {
    let environment: AppEnvironment
    let device: ArchiveDevice

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(DeviceText.line(device, now: Date(), calendar: .current)).font(.subheadline)
            if device.id == environment.setup.deviceId {
                Text("This phone").font(.footnote).foregroundStyle(.secondary)
            } else if device.watched {
                HStack {
                    Button("Not in use any more") {
                        environment.keys.propose(device: device, action: .stopWatching)
                    }
                    Spacer()
                    Button("Lost or stolen", role: .destructive) {
                        environment.keys.propose(device: device, action: .revoke)
                    }
                }
                .buttonStyle(.borderless)
            } else {
                Text("Not watched").font(.footnote).foregroundStyle(.secondary)
            }
        }
    }
}
