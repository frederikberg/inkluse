package com.frederikberg.inkluse.kit.auth

import com.frederikberg.inkluse.kit.TestServer
import com.frederikberg.inkluse.kit.engine.EngineErrorKind
import com.frederikberg.inkluse.kit.engine.EngineException
import com.frederikberg.inkluse.kit.setup.InMemorySecretStore
import com.frederikberg.inkluse.kit.setup.SecretItem
import com.frederikberg.inkluse.kit.setup.SecretStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import okhttp3.ConnectionSpec
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class SignInTest {
    private val server = TestServer()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val secrets = InMemorySecretStore()
    private val http = OkHttpClient()

    @After
    fun tearDown() {
        scope.cancel()
        server.close()
    }

    private fun signIn() = SignIn(scope, secrets, AuthConfigClient(http, SignIn.REDIRECT_URI), OidcClient(http))

    private fun scriptProvider() {
        val base = server.baseUrl
        server.script(
            "/api/auth/config",
            TestServer.json("""{"issuer":"$base","client_id":"native","scopes":"openid offline_access"}"""),
        )
        server.script(
            "/.well-known/openid-configuration",
            TestServer.json(
                """{"issuer":"$base","authorization_endpoint":"$base/oauth/v2/authorize","token_endpoint":"$base/oauth/v2/token"}""",
            ),
        )
    }

    private suspend fun signedIn(): SignIn {
        scriptProvider()
        server.script(
            "/oauth/v2/token",
            TestServer.json("""{"access_token":"access-1","refresh_token":"refresh-1","expires_in":3600}"""),
        )
        val signIn = signIn()
        val url = signIn.begin(server.baseUrl)!!.toHttpUrl()
        signIn.complete("${SignIn.REDIRECT_URI}?code=c&state=${url.queryParameter("state")}")
        return signIn
    }

    @Test
    fun `a completed sign-in survives a restart and hands its token to the library`() =
        runBlocking {
            val first = signedIn()
            assertTrue(first.state.value is SignInState.SignedIn)

            val restarted = signIn().also { it.restore() }

            assertEquals(SignInState.SignedIn(server.baseUrl), restarted.state.value)
            assertEquals("access-1", restarted.tokenProvider.token(forceRefresh = false))
        }

    @Test
    fun `a redirect that is not this attempt's is refused and stores nothing`() =
        runBlocking {
            scriptProvider()
            val signIn = signIn()
            signIn.begin(server.baseUrl)

            signIn.complete("${SignIn.REDIRECT_URI}?code=c&state=someone-else")

            assertTrue(signIn.status.value is SignInStatus.Failed)
            assertTrue(signIn.state.value is SignInState.SignedOut)
            assertTrue(server.requestsTo("/oauth/v2/token").isEmpty())
        }

    @Test
    fun `a refused renewal ends the sign-in and the library's call fails as signed out`() =
        runBlocking {
            val signIn = signedIn()
            server.script("/oauth/v2/token", TestServer.json("""{"error":"invalid_grant"}""", code = 400))

            try {
                signIn.tokenProvider.token(forceRefresh = true)
                fail("a refused renewal returned a token")
            } catch (e: EngineException) {
                assertEquals(EngineErrorKind.SIGNED_OUT, e.kind)
            }
            assertEquals(SignInState.SignedOut(ended = true), signIn.state.value)
            assertEquals(SignInState.SignedOut(), signIn().also { it.restore() }.state.value)
        }

    @Test
    fun `a renewal the provider answers replaces the token the library gets`() =
        runBlocking {
            val signIn = signedIn()
            server.script(
                "/oauth/v2/token",
                TestServer.json("""{"access_token":"access-2","refresh_token":"refresh-2","expires_in":3600}"""),
            )

            assertEquals("access-2", signIn.tokenProvider.token(forceRefresh = true))
            assertEquals("access-2", signIn().also { it.restore() }.tokenProvider.token(forceRefresh = false))
        }

    @Test
    fun `a refresh refused without invalid_grant keeps the sign-in`() =
        runBlocking {
            val signIn = signedIn()
            server.script("/oauth/v2/token", TestServer.json("""{"message":"blocked"}""", code = 403))

            try {
                signIn.tokenProvider.token(forceRefresh = true)
                fail("a refused renewal returned a token")
            } catch (e: EngineException) {
                assertEquals(EngineErrorKind.NETWORK, e.kind)
            }
            assertEquals(SignInState.SignedIn(server.baseUrl), signIn.state.value)
            assertEquals(SignInState.SignedIn(server.baseUrl), signIn().also { it.restore() }.state.value)
        }

    @Test
    fun `a sign-in that could not be read at start is read again before a call`() =
        runBlocking {
            signedIn()
            var refuse = true
            val refusing =
                object : SecretStore by secrets {
                    override fun read(item: SecretItem): ByteArray? {
                        if (refuse) throw SecretStoreException("locked")
                        return secrets.read(item)
                    }
                }
            val restarted =
                SignIn(
                    scope,
                    refusing,
                    AuthConfigClient(http, SignIn.REDIRECT_URI),
                    OidcClient(http),
                ).also { it.restore() }
            assertTrue(restarted.state.value is SignInState.SignedOut)

            refuse = false

            assertEquals("access-1", restarted.tokenProvider.token(forceRefresh = false))
            assertTrue("the stored sign-in is kept", secrets.has(SecretItem.SIGN_IN))
        }

    @Test
    fun `an address with plain http is refused for that reason, not as unreachable`() =
        runBlocking {
            // A client that allows TLS only refuses plain http as the platform does for a release build.
            val tlsOnly = OkHttpClient.Builder().connectionSpecs(listOf(ConnectionSpec.MODERN_TLS)).build()
            val signIn = SignIn(scope, secrets, AuthConfigClient(tlsOnly, SignIn.REDIRECT_URI), OidcClient(tlsOnly))

            assertEquals(null, signIn.begin("http://localhost"))

            assertEquals(SignInStatus.Failed(HTTPS_ONLY), signIn.status.value)
        }
}
