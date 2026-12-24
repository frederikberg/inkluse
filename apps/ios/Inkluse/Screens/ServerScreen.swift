import InkluseKit
import SwiftUI

/// 1. Server: the address, Sign in.
struct ServerScreen: View {
    let environment: AppEnvironment
    @Bindable private var setup: SetupModel

    init(environment: AppEnvironment) {
        self.environment = environment
        setup = environment.setup
    }

    var body: some View {
        SetupPage(title: "Inkluse") {
            Text(
                "Inkluse keeps an encrypted archive of your Signal history on a server you choose. Type its address and sign in."
            )
            TextField("inkluse.example.org", text: $setup.addressText)
                .textContentType(.URL)
                .keyboardType(.URL)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .submitLabel(.go)
                .onSubmit { Task { await setup.signIn() } }
                .padding(12)
                .background(.quaternary, in: RoundedRectangle(cornerRadius: 10))
                .accessibilityIdentifier("server-address")
            Button {
                Task { await setup.signIn() }
            } label: {
                HStack {
                    Text("Sign in")
                    if setup.busy { ProgressView() }
                }
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(setup.busy || setup.addressText.isEmpty)
            .accessibilityIdentifier("sign-in")
            MessageLine(text: setup.message)
            // The sign-in that sent the person here is still stored until a new one replaces it.
            if setup.hasSignIn, setup.vaultURL != nil {
                Button("Back") { Task { await setup.resume() } }
                    .font(.footnote)
                    .disabled(setup.busy)
                    .accessibilityIdentifier("server-back")
            }
        }
    }
}
