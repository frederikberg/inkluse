package com.frederikberg.inkluse.kit.auth

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * The token set a sign-in leaves behind. One value, replaced whole on every refresh, so a rotated
 * refresh token can never be stored apart from the access token it arrived with.
 */
@Serializable
data class OidcTokens(
    @SerialName("access_token") val accessToken: String,
    /** Null when the provider issued none (no `offline_access` grant): the session then ends with the access token. */
    @SerialName("refresh_token") val refreshToken: String? = null,
    /** Epoch milliseconds; null when the provider stated no lifetime, so the token is used until the server refuses it. */
    @SerialName("expires_at_ms") val expiresAtMs: Long? = null,
    val issuer: String,
    @SerialName("client_id") val clientId: String,
) {
    /** Whether the access token is expired or about to be, with [skewMs] of margin for travel time and clock drift. */
    fun isExpired(
        nowMs: Long,
        skewMs: Long = DEFAULT_SKEW_MS,
    ): Boolean = expiresAtMs?.let { it - nowMs <= skewMs } ?: false

    /** The token set with its secrets masked, for logs. */
    override fun toString(): String = "OidcTokens(issuer=$issuer, clientId=$clientId, refreshToken=${refreshToken?.let {
        "…"
    }})"

    companion object {
        const val DEFAULT_SKEW_MS: Long = 60_000
    }
}
