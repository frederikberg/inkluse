package com.frederikberg.inkluse.kit.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The fake engine's screens are photographed by the emulator walk, so its numbers must describe one
 * phone: what each run leaves follows from the first look and from what earlier runs archived.
 */
class FakeNumbersTest {
    private val look = FakeScript.SAMPLE_FIRST_LOOK
    private val onPhone = FakeEngine.mediaOnPhone(look)

    private class Phone(
        script: FakeScript,
    ) {
        val engine = FakeEngine(script.copy(folder = FakeScript.Folder.COMPLETE, stepMs = 0), sleep = {})
        private val tokens = TokenProvider { "token" }
        private val device = engine.newDevice()
        private val enrolled =
            engine.enrol(
                EnrolRequest(
                    "https://vault.example.org",
                    engine.newArchiveKey(),
                    device.deviceSecret,
                    "/state",
                    emptyList(),
                ),
                tokens,
            )
        private val importer = engine.importer("/state", "Inkluse for Android test")
        val totals = mutableSetOf<Long>()

        fun import(pastBreaker: Boolean = false): RunOutcome =
            importer.run(
                RunKeys(enrolled.readKey, device.deviceSecret, ByteArray(32)),
                NoSource,
                tokens,
                { _, _, _, _, bytesTotal -> totals += bytesTotal },
                RunMode.Import(meteredOk = true, budgetSeconds = null, pastBreaker = pastBreaker),
            )

        val status get() = importer.status(0)
    }

    private object NoSource : Source {
        override fun list(dir: String): List<SourceEntry> = emptyList()

        override fun open(path: String): Int = throw UnsupportedOperationException()
    }

    @Test
    fun `the first look describes one backup`() {
        assertTrue(look.attachmentsNotOnPhone < look.attachments)
        assertTrue("missing attachments are not on the phone", onPhone < look.mediaBytes)
        assertTrue("the backup holds what is on the phone", look.signalBackupBytes > onPhone)
        val room = FakeScript().room!!
        assertTrue("the first look has room for the attachments", room.quotaBytes - room.usedBytes >= look.mediaBytes)
    }

    @Test
    fun `an import sends the media on the phone and leaves none waiting`() {
        val phone = Phone(FakeScript())
        assertEquals(RunResult.OK, phone.import().result)
        assertEquals(setOf(onPhone - onPhone % 20), phone.totals - 0L)
        assertEquals(Waiting(0, 0, 0), phone.status.waiting)
    }

    @Test
    fun `an import that archived nothing leaves the whole backup waiting`() {
        val phone = Phone(FakeScript(budgetTooShort = true))
        assertEquals(RunResult.UNFINISHED, phone.import().result)
        assertNull("nothing archived", phone.status.sourceClockMs)
        assertEquals(look.messages, phone.status.waiting.messages)
        assertEquals(onPhone, phone.status.waiting.mediaBytes)
    }

    @Test
    fun `a metered import leaves all the media on the phone waiting`() {
        val phone = Phone(FakeScript(mediaWaitingAfterImport = true))
        assertEquals(RunResult.OK_MEDIA_WAITING, phone.import().result)
        assertEquals(0, phone.status.waiting.messages)
        assertEquals(onPhone, phone.status.waiting.mediaBytes)
    }

    @Test
    fun `the breaker trips over what was archived`() {
        val phone = Phone(FakeScript(breaker = Breaker(look.messages, 5_812)))
        assertEquals("nothing archived to compare with", RunResult.OK, phone.import().result)
        assertEquals(RunReason.BREAKER, phone.import().reason)
        val breaker = phone.status.breaker!!
        assertNotNull("Archived up to names the first import's backup", phone.status.sourceClockMs)
        assertEquals(look.messages, breaker.known)
        assertTrue(breaker.changed < breaker.known)
    }

    @Test
    fun `a full archive is full at its quota`() {
        val phone = Phone(FakeScript(archiveFull = FakeEngine.QUOTA_EXCEEDED))
        assertEquals(RunReason.ARCHIVE_FULL, phone.import().reason)
        val room = phone.status.archiveFull!!.room!!
        assertEquals(room.quotaBytes, room.usedBytes)
    }
}
