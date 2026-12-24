import InkluseKit
import SwiftUI

/// A field that takes a secret only through the system paste control, so no paste permission
/// prompt appears and nothing is typed. An accepted paste clears the clipboard. The debug bridge
/// hands text to the same handler.
struct SecretPasteField: View {
    let environment: AppEnvironment
    let prompt: String
    let accessibilityID: String
    let accept: @MainActor (String) async -> Bool
    /// Which field holds the paste handler: a field replacing another may appear before the old
    /// one disappears, and the old one's leaving must not take the new one's handler with it.
    @State private var token = UUID()

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(prompt)
                .font(.subheadline)
                .foregroundStyle(.secondary)
            PasteButton(payloadType: String.self) { strings in
                guard let text = strings.first else { return }
                Task { @MainActor in await handle(text) }
            }
            .labelStyle(.titleAndIcon)
            .accessibilityIdentifier(accessibilityID)
        }
        .onAppear {
            environment.screen.pasteHandler = { text in await handle(text) }
            environment.screen.pasteHandlerOwner = token
        }
        .onDisappear {
            guard environment.screen.pasteHandlerOwner == token else { return }
            environment.screen.pasteHandler = nil
            environment.screen.pasteHandlerOwner = nil
        }
    }

    @MainActor
    private func handle(_ text: String) async -> Bool {
        let accepted = await accept(text)
        if accepted { Pasteboard.clearAfterPaste() }
        return accepted
    }
}

/// Shows a key with Copy. The copy is local to this phone and expires; the button says so until
/// it has.
struct KeyBox: View {
    let key: String
    let accessibilityID: String
    /// When the newest copy leaves the clipboard; `nil` before a copy and once it has.
    @State private var copiedUntil: Date?

    private var copied: Bool { copiedUntil != nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(key)
                .font(.system(.callout, design: .monospaced))
                .textSelection(.disabled)
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.quaternary, in: RoundedRectangle(cornerRadius: 10))
                .accessibilityIdentifier(accessibilityID)
            Button {
                Pasteboard.copySecret(key)
                copiedUntil = Pasteboard.lastCopy?.expiresAt
            } label: {
                Label(copied ? "Copied for 2 minutes" : "Copy", systemImage: copied ? "checkmark" : "doc.on.doc")
            }
            .buttonStyle(.borderedProminent)
            .accessibilityIdentifier(accessibilityID + "-copy")
        }
        .task(id: copiedUntil) {
            guard let until = copiedUntil else { return }
            try? await Task.sleep(for: .seconds(max(0, until.timeIntervalSinceNow)))
            if !Task.isCancelled { copiedUntil = nil }
        }
    }
}

/// The one sentence saying what went wrong.
struct MessageLine: View {
    let text: String?

    var body: some View {
        if let text {
            Label(text, systemImage: "exclamationmark.circle")
                .font(.callout)
                .foregroundStyle(.red)
                .accessibilityIdentifier("message")
        }
    }
}

/// A setup screen: a title, a scrolling body, nothing else.
struct SetupPage<Content: View>: View {
    let title: String
    @ViewBuilder let content: Content

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    content
                }
                .padding(20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .navigationTitle(title)
        }
    }
}
