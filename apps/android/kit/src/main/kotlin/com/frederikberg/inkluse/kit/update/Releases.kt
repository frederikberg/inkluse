package com.frederikberg.inkluse.kit.update

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.OkHttpClient
import okhttp3.Request

/**
 * The weekly look at the public releases: one unauthenticated GET of the newest release, nothing
 * sent but the request itself. The app installed from a release page learns of a newer version only
 * this way.
 */
object Releases {
    /** Where Inkluse's source is, which every build is made from. */
    const val SOURCE = "https://github.com/frederikberg/inkluse"

    /** The repository's newest release, as GitHub's API answers it. */
    const val LATEST = "https://api.github.com/repos/frederikberg/inkluse/releases/latest"

    /** The page of a release, where its APK is. */
    const val PAGE = "$SOURCE/releases/tag/"

    private val TAG = Regex("""v(\d+)\.(\d+)\.(\d+)""")
    private val VERSION = Regex("""(\d+)\.(\d+)\.(\d+)(-.+)?""")
    private val json = Json { ignoreUnknownKeys = true }

    /** The newest release's tag (`v0.3.0`), or null when the feed cannot be read or names no version. */
    fun latest(
        http: OkHttpClient,
        url: String,
    ): String? =
        runCatching {
            http
                .newCall(
                    Request
                        .Builder()
                        .url(url)
                        .header("Accept", "application/vnd.github+json")
                        .build(),
                ).execute()
                .use {
                    if (!it.isSuccessful) return null
                    json
                        .parseToJsonElement(it.body.string())
                        .jsonObject["tag_name"]
                        ?.jsonPrimitive
                        ?.content
                        ?.takeIf(TAG::matches)
                }
        }.getOrNull()

    /**
     * Whether [tag] is a version later than [installed] (this build's version name, `0.2.0` or
     * `0.2.0-rc1`), so that it is worth a notification; a pre-release is older than its release.
     */
    fun newer(
        tag: String,
        installed: String,
    ): Boolean {
        val released =
            TAG
                .matchEntire(tag)
                ?.groupValues
                ?.drop(1)
                ?.map(String::toInt) ?: return false
        val match = VERSION.matchEntire(installed) ?: return false
        val have =
            match.groupValues
                .drop(1)
                .take(3)
                .map(String::toInt)
        for (i in 0..2) if (released[i] != have[i]) return released[i] > have[i]
        return match.groupValues[4].isNotEmpty()
    }

    /** Whether the owner is told of [tag]: it is newer than [installed] and was not announced before. */
    fun announce(
        tag: String?,
        installed: String,
        announced: String?,
    ): Boolean = tag != null && tag != announced && newer(tag, installed)

    /** "0.3.0" of `v0.3.0`. */
    fun version(tag: String): String = tag.removePrefix("v")
}
