package com.frederikberg.inkluse.kit.auth

import kotlinx.coroutines.CancellationException
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.IOException
import java.net.UnknownServiceException

/** What the app needs to sign in at a vault: the vault's `GET /api/auth/config` plus the app's own redirect. */
data class AuthConfig(
    val issuer: String,
    val clientId: String?,
    val scopes: String,
    /** The address the provider sends the browser back to; the app's, not the vault's. */
    val redirectUri: String,
    /** Days a sign-in lasts at the identity provider, when the vault states it. */
    val signInDays: Int? = null,
)

/** Reads a vault's sign-in parameters; the one call to the vault the app makes itself. */
class AuthConfigClient(
    private val http: OkHttpClient,
    private val redirectUri: String,
) {
    @Serializable
    private class Wire(
        val issuer: String,
        @SerialName("client_id") val clientId: String? = null,
        val scopes: String,
        @SerialName("sign_in_days") val signInDays: Int? = null,
    )

    private val json = Json { ignoreUnknownKeys = true }

    /** [vaultUrl] as the person typed it; a bare host means HTTPS. */
    suspend fun fetch(vaultUrl: String): AuthConfig {
        val base = VaultAddress.normalize(vaultUrl) ?: throw OidcError.Unavailable("This is not a server address.")
        val response =
            try {
                http
                    .newCall(
                        Request
                            .Builder()
                            .url("$base/api/auth/config")
                            .header("Accept", "application/json")
                            .build(),
                    ).awaitRaw()
            } catch (e: CancellationException) {
                throw e
            } catch (e: UnknownServiceException) {
                // Plain http: the platform or the client refuses it before any connection is made.
                throw OidcError.Unavailable(
                    if (base.startsWith("http://")) HTTPS_ONLY else "The server could not be reached.",
                )
            } catch (e: IOException) {
                throw OidcError.Unavailable("The server could not be reached.")
            }
        if (response.code !in
            200..299
        ) {
            throw OidcError.Unavailable("This address does not answer like an Inkluse server.")
        }
        val wire =
            runCatching { json.decodeFromString<Wire>(response.body.decodeToString()) }
                .getOrElse { throw OidcError.Unavailable("This address does not answer like an Inkluse server.") }
        return AuthConfig(wire.issuer, wire.clientId, wire.scopes, redirectUri, wire.signInDays?.takeIf { it > 0 })
    }
}

const val HTTPS_ONLY = "The address has to start with https://."

/** The form a typed server address is kept and used in. */
object VaultAddress {
    /** `https://host[:port][/path]` without a trailing slash, or null when [typed] is no address. */
    fun normalize(typed: String): String? {
        val trimmed = typed.trim().trimEnd('/')
        if (trimmed.isEmpty()) return null
        val withScheme = if ("://" in trimmed) trimmed else "https://$trimmed"
        val url = withScheme.toHttpUrlOrNull() ?: return null
        return url.toString().trimEnd('/')
    }
}
