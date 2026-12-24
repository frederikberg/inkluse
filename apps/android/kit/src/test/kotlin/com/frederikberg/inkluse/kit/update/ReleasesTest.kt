package com.frederikberg.inkluse.kit.update

import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import okhttp3.OkHttpClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ReleasesTest {
    @Test
    fun `a later release is newer, an equal or earlier one is not, and a pre-release is older than its release`() {
        assertTrue(Releases.newer("v0.3.0", "0.2.9"))
        assertTrue(Releases.newer("v1.0.0", "0.10.0"))
        assertTrue(Releases.newer("v0.2.10", "0.2.9"))
        assertFalse(Releases.newer("v0.2.0", "0.2.0"))
        assertFalse(Releases.newer("v0.1.9", "0.2.0"))
        assertTrue(Releases.newer("v0.2.0", "0.2.0-rc1"))
        assertFalse("a tag of another shape is no version", Releases.newer("nightly", "0.2.0"))
    }

    @Test
    fun `each newer version is announced once`() {
        assertTrue(Releases.announce("v0.3.0", "0.2.0", announced = null))
        assertFalse(Releases.announce("v0.3.0", "0.2.0", announced = "v0.3.0"))
        assertTrue(Releases.announce("v0.4.0", "0.2.0", announced = "v0.3.0"))
        assertFalse(Releases.announce(null, "0.2.0", announced = null))
        assertFalse(Releases.announce("v0.2.0", "0.2.0", announced = null))
    }

    @Test
    fun `the feed's tag is read, and anything else reads as no answer`() {
        MockWebServer().use { server ->
            server.enqueue(MockResponse.Builder().body("""{"tag_name":"v0.3.0","name":"Inkluse 0.3.0"}""").build())
            server.enqueue(
                MockResponse
                    .Builder()
                    .code(403)
                    .body("""{"message":"rate limit"}""")
                    .build(),
            )
            server.enqueue(MockResponse.Builder().body("not json").build())
            server.enqueue(MockResponse.Builder().body("""{"tag_name":"latest"}""").build())
            server.start()
            val http = OkHttpClient()
            val url = server.url("/repos/frederikberg/inkluse/releases/latest").toString()

            assertEquals("v0.3.0", Releases.latest(http, url))
            assertNull(Releases.latest(http, url))
            assertNull(Releases.latest(http, url))
            assertNull(Releases.latest(http, url))
            val request = server.takeRequest()
            assertNull("no token is sent", request.headers["Authorization"])
            assertEquals("GET", request.method)
        }
        assertNull("an unreachable feed is no answer", Releases.latest(OkHttpClient(), "http://127.0.0.1:9/none"))
    }
}
