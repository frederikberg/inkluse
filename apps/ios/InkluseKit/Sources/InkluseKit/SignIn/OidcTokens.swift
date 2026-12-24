import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// The token set a sign-in leaves behind. One value, replaced whole on every refresh, so a rotated
/// refresh token is never stored apart from the access token it arrived with.
public struct OidcTokens: Sendable, Equatable, Codable {
    public var accessToken: String
    /// `nil` when the provider issued none: the session then ends when the access token does.
    public var refreshToken: String?
    /// `nil` when the provider stated no lifetime; the token is then used until it is refused.
    public var expiresAt: Date?
    public let issuer: String
    public let clientId: String

    public init(
        accessToken: String, refreshToken: String? = nil, expiresAt: Date? = nil, issuer: String, clientId: String
    ) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.expiresAt = expiresAt
        self.issuer = issuer
        self.clientId = clientId
    }

    /// Expired or about to be, with `skew` seconds of margin for travel time and clock drift.
    public func isExpired(at now: Date, skew: TimeInterval = 60) -> Bool {
        guard let expiresAt else { return false }
        return expiresAt.timeIntervalSince(now) <= skew
    }
}

/// The PKCE (RFC 7636) half of the authorization-code sign-in: a secret the app invents, and the
/// SHA-256 challenge of it that travels in the browser redirect, so an intercepted authorization
/// code is useless to anything that never saw the secret.
public enum Pkce {
    public struct Pair: Sendable, Equatable {
        public let verifier: String
        public let challenge: String
    }

    /// A fresh verifier (43 characters of 256 random bits) with its `S256` challenge.
    public static func makePair() -> Pair {
        let verifier = randomURLSafeString(byteCount: 32)
        return Pair(verifier: verifier, challenge: challenge(forVerifier: verifier))
    }

    /// `BASE64URL(SHA256(ASCII(verifier)))`, unpadded.
    public static func challenge(forVerifier verifier: String) -> String {
        base64URL(Data(SHA256.hash(data: Data(verifier.utf8))))
    }

    /// Unpadded base64url of `byteCount` random bytes: the `state` parameter, and the verifier.
    public static func randomURLSafeString(byteCount: Int = 32) -> String {
        var generator = SystemRandomNumberGenerator()
        return base64URL(Data((0..<byteCount).map { _ in UInt8.random(in: .min ... .max, using: &generator) }))
    }

    static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

/// A short line for the screen from any error a sign-in or an engine call throws.
public enum UserMessage {
    public static func of(_ error: any Error) -> String {
        switch error {
        case let error as OidcError: return error.message
        case let error as EngineError:
            switch error {
            case .invalidKey(let text), .refused(let text): return text
            case .signedOut: return "This phone was signed out. Sign in again."
            case .unavailable(let text): return text
            case .rotatedElsewhere:
                return "The archive got a new key on another device. Paste the archive key under Keys to continue."
            case .busy: return "An import is running. Try again when it has finished."
            case .failed(let text): return text
            }
        case let error as URLError:
            switch error.code {
            case .notConnectedToInternet, .networkConnectionLost, .dataNotAllowed:
                return "No internet connection."
            case .cannotFindHost, .cannotConnectToHost, .dnsLookupFailed:
                return "The server could not be reached."
            case .timedOut:
                return "The connection timed out."
            case .secureConnectionFailed, .serverCertificateUntrusted, .serverCertificateHasBadDate,
                .serverCertificateNotYetValid, .serverCertificateHasUnknownRoot:
                return "The connection's security could not be verified."
            default:
                return error.localizedDescription
            }
        default:
            return (error as NSError).localizedDescription
        }
    }
}

/// What a person types as the server's address, made into the vault's base URL.
public enum VaultAddress {
    /// `inkluse.example.org` becomes `https://inkluse.example.org`. Plain `http` is kept only for a
    /// loopback address, which is what a development vault on the same machine is.
    public static func normalize(_ typed: String) -> URL? {
        var text = typed.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, !text.contains(" ") else { return nil }
        if !text.contains("://") { text = "https://" + text }
        while text.hasSuffix("/") { text.removeLast() }
        guard let components = URLComponents(string: text), let host = components.host, !host.isEmpty else {
            return nil
        }
        let loopback = host == "localhost" || host == "127.0.0.1"
        guard components.scheme == "https" || (components.scheme == "http" && loopback) else { return nil }
        return components.url
    }

    /// A typed address with plain `http://` to anything but this machine, which `normalize`
    /// refuses.
    public static func isPlainHTTP(_ typed: String) -> Bool {
        typed.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix("http://")
            && normalize(typed) == nil
    }
}
