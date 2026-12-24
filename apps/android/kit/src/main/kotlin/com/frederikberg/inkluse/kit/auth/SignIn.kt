package com.frederikberg.inkluse.kit.auth

import com.frederikberg.inkluse.kit.engine.EngineErrorKind
import com.frederikberg.inkluse.kit.engine.EngineException
import com.frederikberg.inkluse.kit.engine.TokenProvider
import com.frederikberg.inkluse.kit.setup.SecretItem
import com.frederikberg.inkluse.kit.setup.SecretStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.net.URI

/** Whether the app holds a sign-in, and at which vault. */
sealed interface SignInState {
    /** [ended] is set when a stored sign-in was refused, so the screen can say so instead of reading as a first start. */
    data class SignedOut(
        val ended: Boolean = false,
    ) : SignInState

    data class SignedIn(
        val vaultUrl: String,
    ) : SignInState
}

/** Where a sign-in attempt stands, for the server screen. */
sealed interface SignInStatus {
    data object Idle : SignInStatus

    data object Working : SignInStatus

    /** The browser shows the provider's page; nothing comes back until the person finishes there. */
    data object WaitingForBrowser : SignInStatus

    data object Exchanging : SignInStatus

    data class Failed(
        val message: String,
    ) : SignInStatus
}

/**
 * The app's one sign-in: the authorization-code flow with PKCE in the system browser, the token set
 * sealed in the [SecretStore], renewal through [TokenRefresher], and [tokenProvider] for the import
 * library, which makes every call to the vault itself.
 *
 * With [fixture] set no provider is involved: signing in stores an invented token set at once, which
 * is what fixture mode runs on.
 */
class SignIn(
    private val scope: CoroutineScope,
    private val secrets: SecretStore,
    private val configs: AuthConfigClient,
    private val oidc: OidcClient,
    private val fixture: Boolean = false,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    @Serializable
    private class Stored(
        val vaultUrl: String,
        val tokens: OidcTokens,
        /** When the person signed in, and for how many days the vault says a sign-in lasts. */
        val signedInAtMs: Long? = null,
        val signInDays: Int? = null,
    )

    private val json = Json { ignoreUnknownKeys = true }
    private val flow = SignInFlow(oidc)
    private val lock = Any()

    private val _state = MutableStateFlow<SignInState>(SignInState.SignedOut())
    val state: StateFlow<SignInState> = _state.asStateFlow()

    private val _status = MutableStateFlow<SignInStatus>(SignInStatus.Idle)
    val status: StateFlow<SignInStatus> = _status.asStateFlow()

    private class Attempt(
        val vaultUrl: String,
        val pending: SignInFlow.Pending,
        val signInDays: Int?,
    )

    private var attempt: Attempt? = null
    private var holder: OidcTokenHolder? = null
    private var refresher: TokenRefresher? = null

    /**
     * When the stored sign-in ends at the identity provider: the sign-in's time plus the lifetime the
     * vault states. Null when the vault states none, or for a sign-in made before it did.
     */
    fun endsAtMs(): Long? {
        val stored = stored() ?: return null
        val at = stored.signedInAtMs ?: return null
        val days = stored.signInDays ?: return null
        return at + days * DAY_MS
    }

    /**
     * Uses a token set obtained without this app's browser flow, such as a test vault's token, with
     * the sign-in lifetime [signInDays] a vault would state. The sign-in has no renewal unless
     * [tokens] carries a refresh token.
     */
    fun adopt(
        vaultUrl: String,
        tokens: OidcTokens,
        signInDays: Int? = null,
    ) = store(Stored(vaultUrl, tokens, clock(), signInDays))

    /** The vault of the stored sign-in, also after it ended, to prefill the server screen. */
    val lastVaultUrl: String? get() = stored()?.vaultUrl ?: lastTyped

    private var lastTyped: String? = null

    /** Brings back the stored sign-in, if there is one. */
    fun restore() {
        val stored = stored() ?: return
        connect(stored)
    }

    /**
     * Starts a sign-in at the vault [typed] names and returns the address the browser opens, or null
     * when it could not start ([status] says why) or, in fixture mode, when it is already complete.
     */
    suspend fun begin(typed: String): String? {
        val vaultUrl = VaultAddress.normalize(typed) ?: return fail("This is not a server address.")
        lastTyped = vaultUrl
        _status.value = SignInStatus.Working
        if (fixture) {
            store(Stored(vaultUrl, OidcTokens("fixture-access", "fixture-refresh", null, vaultUrl, "fixture")))
            return null
        }
        return try {
            val config = configs.fetch(vaultUrl)
            val started = flow.begin(config)
            synchronized(lock) { attempt = Attempt(vaultUrl, started, config.signInDays) }
            _status.value = SignInStatus.WaitingForBrowser
            started.authorizationUrl
        } catch (e: CancellationException) {
            throw e
        } catch (e: OidcError) {
            fail(e.message.orEmpty())
        }
    }

    /** [callbackUrl] is the full redirect the browser ended on. */
    suspend fun complete(callbackUrl: String) {
        val current = synchronized(lock) { attempt.also { attempt = null } }
        if (current == null) {
            fail("The sign-in did not complete. Start it again.")
            return
        }
        if (!sameRedirect(current.pending.redirectUri, callbackUrl)) {
            fail("The sign-in answer did not belong to this app.")
            return
        }
        _status.value = SignInStatus.Exchanging
        try {
            val tokens = flow.complete(current.pending, callbackUrl)
            store(Stored(current.vaultUrl, tokens, clock(), current.signInDays))
        } catch (e: CancellationException) {
            throw e
        } catch (e: OidcError) {
            fail(e.message.orEmpty())
        }
    }

    fun cancel() {
        synchronized(lock) { attempt = null }
        _status.value = SignInStatus.Idle
    }

    fun browserUnavailable() {
        synchronized(lock) { attempt = null }
        fail("No browser is available to sign in with. Install one and try again.")
    }

    /** Forgets the sign-in on this phone at once and asks the provider to end it, best effort. */
    fun signOut() {
        val tokens = stored()?.tokens
        secrets.delete(SecretItem.SIGN_IN)
        synchronized(lock) {
            holder = null
            refresher = null
        }
        _status.value = SignInStatus.Idle
        _state.value = SignInState.SignedOut()
        if (tokens != null && !fixture) {
            scope.launch {
                try {
                    withTimeout(REVOKE_TIMEOUT_MS) { oidc.revoke(tokens, oidc.discover(tokens.issuer)) }
                } catch (e: CancellationException) {
                    if (e !is TimeoutCancellationException) throw e
                } catch (_: OidcError) {
                    // The phone has forgotten the sign-in; an unreachable provider lets it expire.
                }
            }
        }
    }

    /**
     * What the import library calls for a token. It blocks, as the library's calls do: a renewal runs
     * in [scope] and is awaited. A refused renewal ends the sign-in and fails the call.
     */
    val tokenProvider: TokenProvider =
        TokenProvider { forceRefresh ->
            if (synchronized(lock) { holder } == null) reread()
            val (current, renewer) = synchronized(lock) { holder to refresher }
            if (current == null) throw EngineException(EngineErrorKind.SIGNED_OUT, "Signed out.")
            if (renewer == null) return@TokenProvider current.tokens.accessToken
            val outcome =
                runBlocking {
                    if (forceRefresh) {
                        renewer.refresh(afterRejectionOf = current.tokens.accessToken)
                    } else {
                        renewer.refreshIfNeeded()
                        RefreshOutcome.Refreshed
                    }
                }
            when (outcome) {
                RefreshOutcome.Refreshed -> current.tokens.accessToken
                RefreshOutcome.Unavailable ->
                    throw EngineException(EngineErrorKind.NETWORK, "The sign-in provider could not be reached.")
                RefreshOutcome.Rejected -> {
                    ended()
                    throw EngineException(EngineErrorKind.SIGNED_OUT, "The sign-in has ended.")
                }
            }
        }

    /**
     * A process that started while the store could not be read holds no sign-in: it is read again
     * before a call is told "signed out". One that still cannot be read fails the call as a passing
     * problem, and nothing is erased.
     */
    private fun reread() {
        val stored =
            try {
                readStored()
            } catch (e: SecretStoreException) {
                throw EngineException(EngineErrorKind.NETWORK, "The sign-in on this phone cannot be read right now.")
            }
        stored?.let(::connect)
    }

    /** The vault refused the sign-in for good. */
    fun ended() {
        secrets.delete(SecretItem.SIGN_IN)
        synchronized(lock) {
            holder = null
            refresher = null
        }
        _state.value = SignInState.SignedOut(ended = true)
    }

    private fun store(stored: Stored) {
        secrets.write(SecretItem.SIGN_IN, encode(stored))
        connect(stored)
    }

    private fun connect(stored: Stored) {
        val tokenHolder = OidcTokenHolder(stored.tokens)
        val renewer =
            if (fixture) {
                null
            } else {
                TokenRefresher(
                    scope = scope,
                    holder = tokenHolder,
                    client = oidc,
                    persist = { tokens ->
                        secrets.write(
                            SecretItem.SIGN_IN,
                            encode(Stored(stored.vaultUrl, tokens, stored.signedInAtMs, stored.signInDays)),
                        )
                    },
                    reload = { stored()?.tokens },
                )
            }
        synchronized(lock) {
            holder = tokenHolder
            refresher = renewer
        }
        _status.value = SignInStatus.Idle
        _state.value = SignInState.SignedIn(stored.vaultUrl)
    }

    private fun encode(stored: Stored) = json.encodeToString(Stored.serializer(), stored).toByteArray()

    /** The stored sign-in; null when there is none or it cannot be read now. */
    private fun stored(): Stored? =
        try {
            readStored()
        } catch (e: SecretStoreException) {
            null
        }

    /** Null when there is no stored sign-in; throws [SecretStoreException] when it is there and unreadable. */
    private fun readStored(): Stored? {
        val bytes = secrets.read(SecretItem.SIGN_IN) ?: return null
        return try {
            json.decodeFromString(Stored.serializer(), bytes.decodeToString())
        } catch (e: IllegalArgumentException) {
            throw SecretStoreException("the stored sign-in could not be decoded", e)
        }
    }

    private fun fail(message: String): Nothing? {
        _status.value = SignInStatus.Failed(message)
        return null
    }

    private fun sameRedirect(
        expected: String,
        actual: String,
    ): Boolean {
        val want = runCatching { URI(expected) }.getOrNull() ?: return false
        val got = runCatching { URI(actual) }.getOrNull() ?: return false
        return want.scheme.equals(got.scheme, ignoreCase = true) &&
            want.rawAuthority.orEmpty().equals(got.rawAuthority.orEmpty(), ignoreCase = true) &&
            want.rawPath.orEmpty() == got.rawPath.orEmpty()
    }

    companion object {
        /** Where the provider sends the browser back to; registered with the provider's native client. */
        const val REDIRECT_URI = "com.frederikberg.inkluse:/auth/callback"
        private const val REVOKE_TIMEOUT_MS = 10_000L
        private const val DAY_MS = 86_400_000L
    }
}
