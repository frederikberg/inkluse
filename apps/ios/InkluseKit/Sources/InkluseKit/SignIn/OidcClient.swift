import Foundation

// URLSession and friends live in FoundationNetworking on Linux. On Apple platforms the module does
// not exist and Foundation already has them.
#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif

/// The only HTTP the app does itself: the sign-in. Everything else goes through the engine.
public enum OidcError: Error, Equatable, Sendable {
    /// The vault's sign-in configuration or the provider's discovery document could not be read,
    /// or does not describe this issuer.
    case discoveryFailed(String)
    /// The redirect back to the app carried an error, no code, or a `state` that is not this
    /// attempt's.
    case callbackRejected(String)
    /// The provider answered a token request with a definitive no: an expired, revoked or
    /// already-used code or refresh token. The session is over.
    case rejected(String)
    /// The provider could not be asked, or did not answer sensibly. Says nothing about the
    /// credential.
    case unavailable(String)

    public var isRejection: Bool {
        if case .rejected = self { return true }
        return false
    }

    /// One line for the screen.
    public var message: String {
        switch self {
        case .discoveryFailed(let text), .callbackRejected(let text), .rejected(let text), .unavailable(let text):
            text
        }
    }
}

/// `GET /api/auth/config` of the vault.
public struct AuthConfig: Sendable, Equatable, Decodable {
    public let issuer: String
    public let clientId: String
    /// Space-separated, as the authorization request's `scope` wants them.
    public let scopes: String
    /// How many days a sign-in lasts before the person signs in again; `nil` where the server does
    /// not say.
    public let signInDays: Int?

    enum CodingKeys: String, CodingKey {
        case issuer
        case clientId = "client_id"
        case scopes
        case signInDays = "sign_in_days"
    }

    public init(issuer: String, clientId: String, scopes: String, signInDays: Int? = nil) {
        self.issuer = issuer
        self.clientId = clientId
        self.scopes = scopes
        self.signInDays = signInDays
    }
}

/// What a finished sign-in leaves: the token set, when it happened, and how long the server says
/// it lasts.
public struct SignInResult: Sendable, Equatable {
    public var tokens: OidcTokens
    public var signedInAt: Date
    public var signInDays: Int?

    public init(tokens: OidcTokens, signedInAt: Date, signInDays: Int?) {
        self.tokens = tokens
        self.signedInAt = signedInAt
        self.signInDays = signInDays
    }
}

/// The parts of a provider's `/.well-known/openid-configuration` the sign-in uses.
public struct OidcProviderMetadata: Sendable, Equatable, Decodable {
    public let issuer: String
    public let authorizationEndpoint: URL
    public let tokenEndpoint: URL
    /// `nil` when the provider publishes none; signing out then ends the session on this device
    /// only.
    public let revocationEndpoint: URL?

    enum CodingKeys: String, CodingKey {
        case issuer
        case authorizationEndpoint = "authorization_endpoint"
        case tokenEndpoint = "token_endpoint"
        case revocationEndpoint = "revocation_endpoint"
    }
}

/// Talks OIDC to the provider the vault names: discovery, the authorization URL the system
/// browser sheet opens, the code exchange and the refresh grant. It holds no state;
/// `TokenRefresher` owns when a refresh happens and where the result is kept.
public struct OidcClient: Sendable {
    /// Where the provider sends the browser back. The app's own scheme, so the system browser
    /// sheet hands the redirect straight to the app; the identity provider's client must list it.
    public static let redirectURI = "com.frederikberg.inkluse:/signed-in"
    public static let callbackScheme = "com.frederikberg.inkluse"

    private let urlSession: URLSession
    private let now: @Sendable () -> Date

    public init(urlSession: URLSession = .shared, now: @escaping @Sendable () -> Date = { Date() }) {
        self.urlSession = urlSession
        self.now = now
    }

    // MARK: Discovery

    public func authConfig(vaultURL: URL) async throws -> AuthConfig {
        let url = vaultURL.appendingPathComponent("api/auth/config")
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await urlSession.data(from: url)
        } catch {
            throw OidcError.unavailable(UserMessage.of(error))
        }
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw OidcError.unavailable("This address does not answer like an Inkluse server.")
        }
        guard let config = try? JSONDecoder().decode(AuthConfig.self, from: data), !config.clientId.isEmpty else {
            throw OidcError.discoveryFailed("This server's sign-in settings could not be read.")
        }
        return config
    }

    public func discover(issuer: String) async throws -> OidcProviderMetadata {
        let base = Self.trimmingTrailingSlash(issuer)
        guard let url = URL(string: base + "/.well-known/openid-configuration"),
            let issuerURL = URL(string: base), issuerURL.scheme != nil
        else { throw OidcError.discoveryFailed("The sign-in address is not a valid address.") }

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await urlSession.data(from: url)
        } catch {
            throw OidcError.unavailable(UserMessage.of(error))
        }
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw OidcError.unavailable("The sign-in service did not answer.")
        }
        guard let metadata = try? JSONDecoder().decode(OidcProviderMetadata.self, from: data) else {
            throw OidcError.discoveryFailed("The sign-in service's settings could not be read.")
        }
        // A discovery document naming another issuer, or endpoints on a weaker scheme than the
        // issuer itself, would send the credential somewhere the vault never vouched for.
        guard Self.trimmingTrailingSlash(metadata.issuer) == base,
            metadata.authorizationEndpoint.scheme == issuerURL.scheme,
            metadata.tokenEndpoint.scheme == issuerURL.scheme,
            metadata.revocationEndpoint.map({ $0.scheme == issuerURL.scheme }) ?? true
        else { throw OidcError.discoveryFailed("The sign-in service's settings do not match its address.") }
        return metadata
    }

    // MARK: Authorization request

    /// The URL the system browser sheet opens. `state` and `pkce` are the caller's, kept for
    /// `parseCallback` and `exchangeCode`.
    public func authorizationURL(
        config: AuthConfig, metadata: OidcProviderMetadata, pkce: Pkce.Pair, state: String
    ) throws -> URL {
        guard var components = URLComponents(url: metadata.authorizationEndpoint, resolvingAgainstBaseURL: false)
        else { throw OidcError.discoveryFailed("The sign-in service's settings could not be read.") }
        var items = components.queryItems ?? []
        items += [
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: config.clientId),
            URLQueryItem(name: "redirect_uri", value: Self.redirectURI),
            URLQueryItem(name: "scope", value: config.scopes),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "code_challenge", value: pkce.challenge),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
        ]
        components.queryItems = items
        // A literal `+` in a value would be read back as a space by a form-style query parser.
        components.percentEncodedQuery = components.percentEncodedQuery?
            .replacingOccurrences(of: "+", with: "%2B")
        guard let url = components.url else {
            throw OidcError.discoveryFailed("The sign-in service's settings could not be read.")
        }
        return url
    }

    /// The authorization code in the redirect that ended the browser sheet, once the redirect is
    /// proven to belong to this attempt.
    public func parseCallback(_ callback: URL, expectedState: String) throws -> String {
        let items = URLComponents(url: callback, resolvingAgainstBaseURL: false)?.queryItems ?? []
        func value(_ name: String) -> String? { items.first { $0.name == name }?.value }
        if let error = value("error") {
            throw OidcError.callbackRejected(value("error_description") ?? error)
        }
        guard value("state") == expectedState else {
            throw OidcError.callbackRejected("The sign-in answer did not belong to this attempt.")
        }
        guard let code = value("code"), !code.isEmpty else {
            throw OidcError.callbackRejected("The sign-in answer carried no code.")
        }
        return code
    }

    // MARK: Token requests

    public func exchangeCode(
        _ code: String, pkce: Pkce.Pair, config: AuthConfig, metadata: OidcProviderMetadata
    ) async throws -> OidcTokens {
        let response = try await tokenRequest(
            to: metadata.tokenEndpoint,
            form: [
                ("grant_type", "authorization_code"), ("code", code), ("redirect_uri", Self.redirectURI),
                ("client_id", config.clientId), ("code_verifier", pkce.verifier),
            ])
        return try tokens(from: response, issuer: config.issuer, clientId: config.clientId, previousRefreshToken: nil)
    }

    /// The refresh grant. A provider that rotates refresh tokens returns a new one, which replaces
    /// the old; one that does not leaves the old one in force.
    public func refresh(_ tokens: OidcTokens, metadata: OidcProviderMetadata) async throws -> OidcTokens {
        guard let refreshToken = tokens.refreshToken else { throw OidcError.rejected("no_refresh_token") }
        let response = try await tokenRequest(
            to: metadata.tokenEndpoint,
            form: [
                ("grant_type", "refresh_token"), ("refresh_token", refreshToken), ("client_id", tokens.clientId),
            ])
        return try self.tokens(
            from: response, issuer: tokens.issuer, clientId: tokens.clientId, previousRefreshToken: refreshToken)
    }

    /// Ends the session at the provider. Best effort: the caller has already cleared its own copy.
    public func revoke(_ tokens: OidcTokens) async throws {
        let metadata = try await discover(issuer: tokens.issuer)
        guard let endpoint = metadata.revocationEndpoint else { return }
        let (token, hint) = tokens.refreshToken.map { ($0, "refresh_token") } ?? (tokens.accessToken, "access_token")
        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(
            Self.formEncoded([("token", token), ("token_type_hint", hint), ("client_id", tokens.clientId)]).utf8)
        _ = try? await urlSession.data(for: request)
    }

    private struct TokenResponse: Decodable {
        let accessToken: String?
        let refreshToken: String?
        let expiresIn: Double?
        let error: String?
        let errorDescription: String?

        enum CodingKeys: String, CodingKey {
            case accessToken = "access_token"
            case refreshToken = "refresh_token"
            case expiresIn = "expires_in"
            case error
            case errorDescription = "error_description"
        }
    }

    private func tokenRequest(to endpoint: URL, form: [(String, String)]) async throws -> TokenResponse {
        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.httpBody = Data(Self.formEncoded(form).utf8)

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await urlSession.data(for: request)
        } catch {
            throw OidcError.unavailable(UserMessage.of(error))
        }
        guard let http = response as? HTTPURLResponse else {
            throw OidcError.unavailable("The sign-in service did not answer.")
        }
        let decoded = try? JSONDecoder().decode(TokenResponse.self, from: data)
        if (200..<300).contains(http.statusCode) {
            guard let decoded else { throw OidcError.unavailable("The sign-in service's answer could not be read.") }
            return decoded
        }
        // Only `invalid_grant` (RFC 6749 section 5.2) says the code or refresh token is no good. Any
        // other refusal, such as a 403 from a filter in front of the provider or a 5xx, says
        // nothing about the credential.
        if decoded?.error == "invalid_grant" {
            throw OidcError.rejected(decoded?.errorDescription ?? "invalid_grant")
        }
        throw OidcError.unavailable(
            decoded?.errorDescription ?? "The sign-in service answered HTTP \(http.statusCode).")
    }

    private func tokens(
        from response: TokenResponse, issuer: String, clientId: String, previousRefreshToken: String?
    ) throws -> OidcTokens {
        guard let accessToken = response.accessToken, !accessToken.isEmpty else {
            throw OidcError.unavailable("The sign-in service's answer carried no token.")
        }
        return OidcTokens(
            accessToken: accessToken,
            refreshToken: response.refreshToken ?? previousRefreshToken,
            expiresAt: response.expiresIn.map { now().addingTimeInterval($0) },
            issuer: issuer,
            clientId: clientId
        )
    }

    // MARK: Encoding

    /// `application/x-www-form-urlencoded` with only RFC 3986 unreserved characters left bare, so
    /// a `+` or `=` inside a token cannot be misread as a separator.
    static func formEncoded(_ fields: [(String, String)]) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        func escape(_ text: String) -> String { text.addingPercentEncoding(withAllowedCharacters: allowed) ?? text }
        return fields.map { "\(escape($0.0))=\(escape($0.1))" }.joined(separator: "&")
    }

    private static func trimmingTrailingSlash(_ text: String) -> String {
        text.hasSuffix("/") ? String(text.dropLast()) : text
    }
}
