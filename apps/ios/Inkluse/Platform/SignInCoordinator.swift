import AuthenticationServices
import InkluseKit
import UIKit

/// The sign-in: asks the vault which provider to use, opens it in the system browser sheet, and
/// trades what comes back for a token set.
///
/// The sheet shares cookies with Safari, so a person already signed in to the provider is not
/// asked for a password again. The redirect scheme needs no Info.plist entry: the session
/// intercepts its own callback.
@MainActor
final class SignInCoordinator: NSObject, ASWebAuthenticationPresentationContextProviding {
    private let oidc = OidcClient()
    private var session: ASWebAuthenticationSession?

    /// Read by the system on its own schedule, so it cannot be actor-isolated; set right before
    /// the sheet starts.
    nonisolated(unsafe) private var anchor: ASPresentationAnchor?

    struct Failure: Error, LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    /// The token set with how long the server says a sign-in lasts, or `nil` when the person
    /// closed the sheet.
    func signIn(vaultURL: URL) async throws -> SignInResult? {
        let config = try await oidc.authConfig(vaultURL: vaultURL)
        let metadata = try await oidc.discover(issuer: config.issuer)
        let pkce = Pkce.makePair()
        let state = Pkce.randomURLSafeString()
        let url = try oidc.authorizationURL(config: config, metadata: metadata, pkce: pkce, state: state)
        guard let callback = try await present(url) else { return nil }
        let code = try oidc.parseCallback(callback, expectedState: state)
        let tokens = try await oidc.exchangeCode(code, pkce: pkce, config: config, metadata: metadata)
        return SignInResult(tokens: tokens, signedInAt: Date(), signInDays: config.signInDays)
    }

    private func present(_ url: URL) async throws -> URL? {
        anchor = Self.keyWindow()
        let result: Result<URL, any Error> = await withCheckedContinuation { continuation in
            let session = ASWebAuthenticationSession(url: url, callbackURLScheme: OidcClient.callbackScheme) {
                callback, error in
                if let callback {
                    continuation.resume(returning: .success(callback))
                } else {
                    continuation.resume(returning: .failure(error ?? CocoaError(.userCancelled)))
                }
            }
            session.presentationContextProvider = self
            self.session = session
            if !session.start() {
                continuation.resume(returning: .failure(Failure(message: "The sign-in sheet could not be opened.")))
            }
        }
        session = nil
        switch result {
        case .success(let callback): return callback
        case .failure(let error as ASWebAuthenticationSessionError) where error.code == .canceledLogin: return nil
        case .failure(let error): throw error
        }
    }

    nonisolated func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        anchor ?? ASPresentationAnchor()
    }

    private static func keyWindow() -> UIWindow? {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows)
            .first(where: \.isKeyWindow)
    }
}
