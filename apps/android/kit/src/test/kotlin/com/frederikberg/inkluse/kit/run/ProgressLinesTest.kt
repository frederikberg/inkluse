package com.frederikberg.inkluse.kit.run

import com.frederikberg.inkluse.kit.engine.RunMode
import com.frederikberg.inkluse.kit.engine.RunPhase
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ProgressLinesTest {
    private val minute = 60_000L
    private val gb = 1_000_000_000L

    private fun media(
        sent: Long,
        total: Long = 30 * gb,
        since: Long? = 0,
        from: Long = 0,
        phase: RunPhase = RunPhase.MEDIA,
    ) = RunState.Running(RunMode.Check, phase, 1, 10, sent, total, since, from)

    @Test
    fun `the time left comes from the media phase's own speed, after a minute`() {
        assertNull("too early", ProgressLines.timeLeft(media(gb), minute - 1))
        // 1 GB in 2 minutes: the other 29 GB take 58 minutes.
        assertEquals("about 58 min left at this speed", ProgressLines.timeLeft(media(gb), 2 * minute))
        // 1 GB in 10 minutes: the other 29 GB take 290 minutes, almost five hours.
        assertEquals("about 5 h left at this speed", ProgressLines.timeLeft(media(gb), 10 * minute))
    }

    @Test
    fun `no time left before media, without progress, or from bytes sent before the phase`() {
        assertNull(ProgressLines.timeLeft(media(gb, phase = RunPhase.TEXT), 5 * minute))
        assertNull(ProgressLines.timeLeft(media(gb, since = null), 5 * minute))
        assertNull(ProgressLines.timeLeft(media(0), 5 * minute))
        assertNull("sent before the media phase is no speed", ProgressLines.timeLeft(media(gb, from = gb), 5 * minute))
        assertNull(ProgressLines.timeLeft(media(30 * gb), 5 * minute))
    }
}
