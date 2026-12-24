package com.frederikberg.inkluse.kit.run

import com.frederikberg.inkluse.kit.engine.RunPhase
import com.frederikberg.inkluse.kit.status.Words
import kotlin.math.ceil
import kotlin.math.roundToLong

/** What the import screen says while an import runs: which of its three steps, and how long the last one still takes. */
object ProgressLines {
    /** The media phase has to run this long before a time left is said: earlier it is a guess from nothing. */
    const val MEDIA_WARM_UP_MS = 60_000L

    /** The step the run is in, as "Step 1 of 3: …"; the phases around the three steps say what they do. */
    fun phase(phase: RunPhase): String =
        when (phase) {
            RunPhase.RESUME -> "Finishing what the last run left"
            RunPhase.LEARN -> "Reading what the server already has"
            RunPhase.PICK, RunPhase.AUTHENTICATE, RunPhase.SCAN -> "Step 1 of 3: Reading Signal's backup"
            RunPhase.TEXT -> "Step 2 of 3: Archiving messages"
            RunPhase.MEDIA -> "Step 3 of 3: Archiving media"
            RunPhase.CLOSE -> "Signing what was sent"
        }

    /** What this run has sent, with what it counts. Null before the run knows what it uploads. */
    fun sent(run: RunState.Running): String? =
        run.bytesTotal.takeIf { it > 0 }?.let { "Media sent: ${Words.bytes(run.bytesSent)} of ${Words.bytes(it)}" }

    /**
     * "about 25 min left at this speed" or "about 3 h left at this speed", from the bytes this run
     * sent since its media phase began; null until that phase has run for a minute and sent something.
     */
    fun timeLeft(
        run: RunState.Running,
        nowMs: Long,
    ): String? {
        val since = run.mediaStartedAtMs?.takeIf { run.phase == RunPhase.MEDIA } ?: return null
        val elapsed = nowMs - since
        val sent = run.bytesSent - run.mediaStartBytes
        val left = run.bytesTotal - run.bytesSent
        if (elapsed < MEDIA_WARM_UP_MS || sent <= 0 || left <= 0) return null
        val minutes = ceil(left.toDouble() * elapsed / sent / MINUTE_MS).toLong().coerceAtLeast(1)
        val span = if (minutes < 60) "$minutes min" else "${(minutes / 60.0).roundToLong()} h"
        return "about $span left at this speed"
    }

    private const val MINUTE_MS = 60_000.0
}
