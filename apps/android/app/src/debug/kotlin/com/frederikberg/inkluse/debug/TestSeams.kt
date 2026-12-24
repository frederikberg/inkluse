package com.frederikberg.inkluse.debug

import com.frederikberg.inkluse.kit.engine.Engine
import com.frederikberg.inkluse.kit.engine.Source
import com.frederikberg.inkluse.kit.engine.SourceEntry
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * What the end-to-end test changes in a debug build that runs the import library, set through the
 * debug server:
 * - [archiveKey]: the key *Create a new archive* makes. A test vault serves one archive, so the test
 *   hands the app that archive's key and the rest of setup, paste-back included, runs as it does.
 * - [holdAfter]: Signal's folder stops answering once that many attachment files were opened, until
 *   [release]; the test ends the app at a known point of the media phase.
 */
object TestSeams {
    @Volatile var archiveKey: String? = null

    @Volatile private var holdAfter: Int? = null

    @Volatile private var gate = CountDownLatch(0)

    private val opened = AtomicInteger(0)

    @Volatile var holding = false
        private set

    fun hold(after: Int) {
        opened.set(0)
        gate = CountDownLatch(1)
        holdAfter = after
    }

    fun release() {
        holdAfter = null
        gate.countDown()
    }

    val attachmentsOpened: Int get() = opened.get()

    fun engine(inner: Engine): Engine =
        object : Engine by inner {
            override fun newArchiveKey(): String = archiveKey ?: inner.newArchiveKey()
        }

    fun source(inner: Source): Source =
        object : Source {
            override fun list(dir: String): List<SourceEntry> = inner.list(dir)

            override fun open(path: String): Int {
                if (ATTACHMENT.containsMatchIn(path)) {
                    val after = holdAfter
                    if (opened.incrementAndGet() > (after ?: Int.MAX_VALUE)) {
                        holding = true
                        try {
                            gate.await(HOLD_MINUTES, TimeUnit.MINUTES)
                        } finally {
                            holding = false
                        }
                    }
                }
                return inner.open(path)
            }
        }

    /** An attachment in Signal's `files` folder: `files/<two characters>/<name>`. */
    private val ATTACHMENT = Regex("""(^|/)files/[^/]+/[^/]+$""")
    private const val HOLD_MINUTES = 15L
}
