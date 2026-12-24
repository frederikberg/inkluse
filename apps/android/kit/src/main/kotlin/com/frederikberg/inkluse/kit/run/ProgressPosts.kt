package com.frederikberg.inkluse.kit.run

/**
 * When the first import's progress notification is posted again. A run reports progress far more
 * often than a person can read it, and Android drops a package's notifications beyond a few posts a
 * second, the needs-you notice of the run's end among them. So a new post goes out only when the shown
 * value changed and at least [intervalMs] passed since the last one.
 */
class ProgressPosts(
    private val intervalMs: Long = INTERVAL_MS,
) {
    private var lastAtMs: Long? = null
    private var lastShown: Int? = null

    fun due(
        nowMs: Long,
        shown: Int,
    ): Boolean {
        val last = lastAtMs
        if (shown == lastShown || (last != null && nowMs - last < intervalMs)) return false
        lastAtMs = nowMs
        lastShown = shown
        return true
    }

    companion object {
        const val INTERVAL_MS = 2_000L
    }
}
