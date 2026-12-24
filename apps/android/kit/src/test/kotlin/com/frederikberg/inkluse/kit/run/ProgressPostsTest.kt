package com.frederikberg.inkluse.kit.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ProgressPostsTest {
    @Test
    fun `a run reporting progress thousands of times posts its notification a few times at most`() {
        val posts = ProgressPosts()
        // Ten seconds of a run that reports every millisecond and moves the bar every time.
        val posted = (0 until 10_000).count { ms -> posts.due(nowMs = 1_000_000L + ms, shown = ms / 10) }

        assertTrue("posted $posted times in ten seconds", posted in 1..10)
    }

    @Test
    fun `an unchanged bar is not posted again`() {
        val posts = ProgressPosts()
        assertTrue(posts.due(0, 5))

        assertEquals(false, posts.due(60_000, 5))
        assertTrue(posts.due(60_000, 6))
    }
}
