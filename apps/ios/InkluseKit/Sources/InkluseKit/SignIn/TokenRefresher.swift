import Foundation

/// The token set currently in use. While it holds none it reads the stored one again at every
/// ask: a process that started while the Keychain refused the read is not signed out for that.
public final class OidcTokenHolder: @unchecked Sendable {
    private let lock = NSLock()
    private var current: OidcTokens?
    private let reload: (@Sendable () -> OidcTokens?)?

    public init(_ tokens: OidcTokens?, reload: (@Sendable () -> OidcTokens?)? = nil) {
        current = tokens
        self.reload = reload
    }

    public var tokens: OidcTokens? {
        get {
            lock.withLock {
                if current == nil, let reload { current = reload() }
                return current
            }
        }
        set { lock.withLock { current = newValue } }
    }
}

public enum RefreshOutcome: Sendable, Equatable {
    case refreshed
    /// The provider refused the refresh token: the session is over.
    case rejected
    /// The provider could not be reached. The credential is not known to be bad.
    case unavailable
}

/// Keeps one sign-in alive: renews the access token before and after it lapses, and stores each
/// new token set the moment it arrives.
///
/// Single-flight: however many callers find the token expired or refused at once, the provider
/// is asked once and all of them take its answer. The identity provider rotates refresh tokens,
/// so two simultaneous refreshes with the same one would leave the loser holding a token the
/// winner just retired.
public actor TokenRefresher {
    private let holder: OidcTokenHolder
    private let client: OidcClient
    private let persist: @Sendable (OidcTokens?) -> Void
    private let now: @Sendable () -> Date

    private var metadata: OidcProviderMetadata?
    private var inFlight: Task<RefreshOutcome, Never>?
    private var refusedRefreshToken: String?

    /// `persist` stores a new token set before it is put to use, so a crash between the two
    /// cannot lose a rotated refresh token; it is handed `nil` when the provider refused the
    /// refresh token, the one answer that ends the sign-in.
    public init(
        holder: OidcTokenHolder, client: OidcClient = OidcClient(),
        persist: @escaping @Sendable (OidcTokens?) -> Void, now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.holder = holder
        self.client = client
        self.persist = persist
        self.now = now
    }

    /// A current access token, renewed first when it is expired or `force` is set.
    public func accessToken(force: Bool) async throws -> String {
        guard let tokens = holder.tokens else { throw EngineError.signedOut }
        if force || tokens.isExpired(at: now()) {
            switch await refresh(afterRejectionOf: force ? tokens.accessToken : nil) {
            case .refreshed: break
            case .rejected: throw EngineError.signedOut
            case .unavailable: throw EngineError.unavailable("The sign-in service could not be reached.")
            }
        }
        guard let current = holder.tokens else { throw EngineError.signedOut }
        return current.accessToken
    }

    public func refresh(afterRejectionOf accessToken: String?) async -> RefreshOutcome {
        if let inFlight { return await inFlight.value }
        guard let tokens = holder.tokens else { return .rejected }
        if let accessToken, accessToken != tokens.accessToken { return .refreshed }
        if let refreshToken = tokens.refreshToken, refreshToken == refusedRefreshToken { return .rejected }

        let task = Task { await self.renew(tokens) }
        inFlight = task
        let outcome = await task.value
        inFlight = nil
        return outcome
    }

    private func renew(_ tokens: OidcTokens) async -> RefreshOutcome {
        guard tokens.refreshToken != nil else { return .rejected }
        do {
            let provider: OidcProviderMetadata
            if let metadata {
                provider = metadata
            } else {
                provider = try await client.discover(issuer: tokens.issuer)
                metadata = provider
            }
            let renewed = try await client.refresh(tokens, metadata: provider)
            persist(renewed)
            holder.tokens = renewed
            return .refreshed
        } catch let error as OidcError where error.isRejection {
            refusedRefreshToken = tokens.refreshToken
            persist(nil)
            holder.tokens = nil
            return .rejected
        } catch {
            return .unavailable
        }
    }
}

/// The engine's `TokenProvider` over an asynchronous source. The engine calls it from its own
/// worker thread, never from the main actor, so blocking that thread until the answer is in is
/// what the library expects.
public final class BlockingTokenProvider: TokenProvider, @unchecked Sendable {
    private let fetch: @Sendable (Bool) async throws -> String

    public init(fetch: @escaping @Sendable (Bool) async throws -> String) {
        self.fetch = fetch
    }

    public convenience init(refresher: TokenRefresher) {
        self.init { force in try await refresher.accessToken(force: force) }
    }

    public func token(forceRefresh: Bool) throws -> String {
        let box = ResultBox()
        let semaphore = DispatchSemaphore(value: 0)
        let fetch = self.fetch
        Task.detached {
            do {
                box.result = .success(try await fetch(forceRefresh))
            } catch {
                box.result = .failure(error)
            }
            semaphore.signal()
        }
        semaphore.wait()
        return try box.result!.get()
    }

    private final class ResultBox: @unchecked Sendable {
        var result: Result<String, any Error>?
    }
}

/// A provider that always answers: fixture mode and tests.
public struct StaticTokenProvider: TokenProvider {
    public let value: String?
    public init(_ value: String?) { self.value = value }
    public func token(forceRefresh: Bool) throws -> String {
        guard let value else { throw EngineError.signedOut }
        return value
    }
}
