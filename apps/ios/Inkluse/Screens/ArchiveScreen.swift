import InkluseKit
import SwiftUI

/// 2. Archive: what the sign-in belongs to, the archive key (new, or pasted), and before signing
/// what the archive holds with a question per other device.
struct ArchiveScreen: View {
    let environment: AppEnvironment
    private var setup: SetupModel { environment.setup }

    var body: some View {
        SetupPage(title: "Your archive") {
            phase
            MessageLine(text: setup.message)
        }
    }

    @ViewBuilder private var phase: some View {
        switch setup.archivePhase {
        case .loading:
            ProgressView().frame(maxWidth: .infinity)
        case .choose(let found):
            ChooseArchive(setup: setup, found: found)
        case .lookupFailed:
            LookupFailed(setup: setup)
        case .confirmAnother(let existing):
            ConfirmAnother(setup: setup, existing: existing)
        case .newKey(let key):
            NewKey(environment: environment, key: key)
        case .pasteKey(let expected):
            PasteKey(environment: environment, expected: expected)
        case .devices(let state):
            DevicesBeforeSigning(setup: setup, state: state)
        }
    }
}

private struct ChooseArchive: View {
    let setup: SetupModel
    let found: [ArchiveSummary]

    var body: some View {
        Group {
            if let newest = found.first {
                Text("You have \(archiveName(newest)). Paste its archive key.")
                    .font(.title3)
                Button("Paste its archive key") { Task { await setup.chooseExisting(anchor: newest.anchor) } }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .accessibilityIdentifier("existing-archive")
                ForEach(found.dropFirst(), id: \.anchor) { other in
                    Button("Use \(archiveName(other))") { Task { await setup.chooseExisting(anchor: other.anchor) } }
                }
                Divider()
                Button("Create a new archive instead") { Task { await setup.chooseCreate() } }
                    .accessibilityIdentifier("create-archive")
            } else {
                Text("There is no archive for this sign-in yet.")
                    .font(.title3)
                Button("Create a new archive") { Task { await setup.chooseCreate() } }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .accessibilityIdentifier("create-archive")
                Button("I have an archive key") { Task { await setup.chooseExisting(anchor: nil) } }
                    .accessibilityIdentifier("have-key")
            }
            if setup.busy {
                // The device key is made first; the library takes a few seconds for it.
                HStack(spacing: 10) {
                    ProgressView()
                    Text("Making this phone's device key…")
                }
            }
        }
        .disabled(setup.busy)
    }
}

/// Looking for the sign-in's archives failed: nothing is said about whether one exists, and
/// nothing can be created until the look went through.
private struct LookupFailed: View {
    let setup: SetupModel

    var body: some View {
        Text("Inkluse could not look for this sign-in's archives.")
            .font(.title3)
        Button("Try again") { Task { await setup.retryLoadingArchives() } }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .accessibilityIdentifier("retry-archives")
    }
}

/// "an archive from 22 Dec 2026", or "an archive" where the server does not say when.
private func archiveName(_ archive: ArchiveSummary) -> String {
    archive.createdAt.map { "an archive from \(TextFormat.date($0, calendar: .current))" } ?? "an archive"
}

private struct ConfirmAnother: View {
    let setup: SetupModel
    let existing: ArchiveSummary

    var body: some View {
        Text(
            "A new archive is a second, separate archive with its own key. Your \(archiveName(existing).dropFirst(3)) stays as it is, and this phone stops adding to it."
        )
        Button("Create a second archive", role: .destructive) { Task { await setup.confirmCreateAnother() } }
            .disabled(setup.busy)
            .buttonStyle(.bordered)
            .accessibilityIdentifier("confirm-another")
        Button("Back") { Task { await setup.cancelCreateAnother() } }
    }
}

private struct NewKey: View {
    let environment: AppEnvironment
    let key: String

    var body: some View {
        Text("This is your archive key. Copy it and save it as a new item in your password manager.")
        KeyBox(key: key, accessibilityID: "archive-key")
        Text(
            "It opens everything in the archive. Inkluse forgets it once setup is done; you need it again only for a new phone or a new read key."
        )
        .font(.footnote)
        .foregroundStyle(.secondary)
        SecretPasteField(
            environment: environment, prompt: "Paste it back from your password manager", accessibilityID: "paste-back"
        ) { text in await environment.setup.pasteBack(text) }
        Button("Back") { Task { await environment.setup.backToChoice() } }
            .font(.footnote)
    }
}

private struct PasteKey: View {
    let environment: AppEnvironment
    let expected: String?

    var body: some View {
        Text("Paste the archive key from your password manager.")
        SecretPasteField(environment: environment, prompt: "Archive key", accessibilityID: "paste-archive-key") {
            text in
            await environment.setup.pasteExistingKey(text)
        }
        Button("Back") { Task { await environment.setup.backToChoice() } }
            .font(.footnote)
    }
}

private struct DevicesBeforeSigning: View {
    @Bindable var setup: SetupModel
    let state: ArchiveState

    var body: some View {
        Text(setup.reviewHeadline(state))
            .font(.headline)
            .accessibilityIdentifier("device-list-line")
        let others = setup.otherDevices(in: state)
        if !others.isEmpty {
            Text("Tell Inkluse about each one.")
            ForEach(others) { device in
                DeviceQuestion(device: device, answer: $setup.answers[device.id])
            }
        }
        if !state.exists {
            // Where the archive is created: a server's operator gives everyone else an invite code.
            VStack(alignment: .leading, spacing: 6) {
                TextField("Invite code", text: $setup.inviteCode)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .textContentType(.oneTimeCode)
                    .textFieldStyle(.roundedBorder)
                    .accessibilityIdentifier("invite-code")
                Text("Not the server's operator? Type the invite code the operator gave you.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
        Button {
            Task { await setup.enrol() }
        } label: {
            Text(state.exists ? "Add this phone" : "Create the archive")
                .frame(maxWidth: .infinity)
        }
        .buttonStyle(.borderedProminent)
        .controlSize(.large)
        .disabled(!setup.canEnrol(state) || setup.busy)
        .accessibilityIdentifier("enrol")
        if setup.busy {
            // Signing with the hash-based signature takes the longest of setup.
            HStack(spacing: 10) {
                ProgressView()
                Text(
                    state.exists
                        ? "Adding this phone. This takes a moment…" : "Creating the archive. This takes a moment…")
            }
            .accessibilityIdentifier("enrol-busy")
        } else if !setup.canEnrol(state) {
            Text("Answer for each device to continue.")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .accessibilityIdentifier("enrol-waits")
        }
    }
}

/// The three answers about another device.
struct DeviceQuestion: View {
    let device: ArchiveDevice
    @Binding var answer: SetupModel.DeviceAnswer?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(DeviceText.line(device, now: Date(), calendar: .current))
                .font(.subheadline.weight(.semibold))
            Picker("", selection: $answer) {
                Text("Still in use").tag(SetupModel.DeviceAnswer?.some(.stillInUse))
                Text("Not in use any more").tag(SetupModel.DeviceAnswer?.some(.notInUse))
                Text("Lost or stolen").tag(SetupModel.DeviceAnswer?.some(.lost))
            }
            .pickerStyle(.inline)
            .labelsHidden()
            if answer == .lost {
                Text(DeviceText.lostConsequence)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(12)
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 10))
        .accessibilityIdentifier("device-\(device.id)")
    }
}
