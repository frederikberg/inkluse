package com.frederikberg.inkluse.kit.setup

import com.frederikberg.inkluse.kit.auth.SecretStoreException
import com.frederikberg.inkluse.kit.engine.DeviceInfo
import com.frederikberg.inkluse.kit.engine.Engine
import com.frederikberg.inkluse.kit.engine.EnrolRequest
import com.frederikberg.inkluse.kit.engine.Enrolled
import com.frederikberg.inkluse.kit.engine.FakeEngine
import com.frederikberg.inkluse.kit.engine.FakeScript
import com.frederikberg.inkluse.kit.engine.RunOutcome
import com.frederikberg.inkluse.kit.engine.RunReason
import com.frederikberg.inkluse.kit.engine.RunResult
import com.frederikberg.inkluse.kit.engine.TokenProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class SetupTest {
    private val existingKey = FakeEngine.ARCHIVE_KEY_PREFIX + "0123456789abcdef01234567"
    private val tokens = TokenProvider { "token" }

    /** One phone's storage: what survives the app being ended. */
    private class Phone {
        val secrets = InMemorySecretStore()
        val records = InMemorySetupRecordStore()
    }

    /** A fresh start of the app over [phone]'s storage: what ending and reopening it gives. */
    private fun open(
        phone: Phone,
        engine: Engine,
    ): Setup =
        Setup(
            engine,
            phone.secrets,
            phone.records,
            tokens,
            { "https://vault.invalid" },
            "/state",
            Dispatchers.Unconfined,
            runActive = { false },
            forgetDevice = { forget(engine, "/state") },
        ).also {
            it.start(byScreen = true)
            runBlocking { it.signedIn() }
        }

    @Test
    fun `ending the app after every step of a new archive reaches one archive with this one device`() =
        runBlocking {
            val engine = FakeEngine()
            val phone = Phone()

            open(phone, engine).createArchive()
            val shown = open(phone, engine).view.value.newArchiveKey
            assertNotNull(shown)
            assertEquals("the same key is shown after reopening", shown, open(phone, engine).view.value.newArchiveKey)

            open(phone, engine).pasteBack(shown!!, ownCopy = false)
            assertEquals(SetupStep.REVIEW, phone.records.read()?.step)
            open(phone, engine).let {
                it.review()
                it.enrol()
            }
            val reopened = open(phone, engine)
            assertEquals(SetupStep.SIGNAL, reopened.view.value.step)

            val archive = engine.archive(engine.parseArchiveKey(shown).anchor)!!
            assertEquals(1, archive.devices.size)
            assertEquals(phone.records.read()?.deviceId, archive.devices.single().id)
            assertNull("the archive key is erased once enrolled", phone.secrets.read(SecretItem.ARCHIVE_KEY_INTERIM))
            assertNotNull(phone.secrets.read(SecretItem.READ_KEY))
        }

    @Test
    fun `an invite code reaches the enrolment that creates the archive and can be corrected there`() =
        runBlocking {
            val engine = FakeEngine(FakeScript(inviteRequired = "invite-1"))
            val phone = Phone()
            val setup = open(phone, engine)

            setup.invite("not-it")
            setup.createArchive()
            setup.pasteBack(setup.view.value.newArchiveKey!!, ownCopy = false)
            setup.enrol()
            assertEquals("a refused invite is said as such", EngineMessages.INVITE, setup.view.value.error)
            assertEquals(SetupStep.REVIEW, phone.records.read()?.step)
            assertEquals("the archive is not created", emptyList<String>(), engine.writes.toList())

            val reopened = open(phone, engine)
            reopened.review()
            assertEquals("the kept code is shown again", "not-it", reopened.view.value.invite)
            reopened.invite(" invite-1 ")
            reopened.enrol()

            assertEquals(SetupStep.SIGNAL, phone.records.read()?.step)
            assertEquals("create", engine.writes.first())
            assertNull("the code is erased once the archive exists", phone.secrets.read(SecretItem.INVITE_CODE))
        }

    @Test
    fun `each completed setup step dates the reminder of an unfinished setup`() =
        runBlocking {
            var now = 1_000L
            val engine = FakeEngine()
            val phone = Phone()
            val setup = setup(engine, phone.secrets, phone.records, clock = { now })
            setup.start(byScreen = true)
            assertNull("nothing is completed before the sign-in", phone.records.read()?.stepAtMs)

            setup.signedIn()
            assertEquals(1_000L, phone.records.read()?.stepAtMs)
            now = 2_000L
            setup.createArchive()
            assertEquals("a key shown is no completed step", 1_000L, phone.records.read()?.stepAtMs)
            setup.pasteBack(setup.view.value.newArchiveKey!!, ownCopy = false)
            setup.enrol()
            assertEquals(2_000L, phone.records.read()?.stepAtMs)
            now = 3_000L
            setup.folderChosen("content://tree")
            assertEquals(3_000L, phone.records.read()?.stepAtMs)
            now = 4_000L
            setup.recoveryKey(FakeEngine.SAMPLE_RECOVERY_KEY)
            assertEquals(4_000L, phone.records.read()?.stepAtMs)
        }

    @Test
    fun `the first look's switch to skip disappearing messages is kept`() {
        val phone = Phone()
        val setup = open(phone, FakeEngine())
        setup.skipDisappearing(true)
        assertTrue(phone.records.read()!!.skipDisappearing)
        assertTrue(open(phone, FakeEngine()).view.value.skipDisappearing)
    }

    @Test
    fun `a paste back that is not the shown key creates nothing`() =
        runBlocking {
            val engine = FakeEngine()
            val phone = Phone()
            val setup = open(phone, engine)
            setup.createArchive()

            setup.pasteBack(FakeEngine.ARCHIVE_KEY_PREFIX + "ffffffffffffffffffffffff", ownCopy = false)

            assertEquals(SetupStep.NEW_ARCHIVE_KEY, setup.view.value.step)
            assertNotNull(setup.view.value.error)
            assertTrue(engine.writes.isEmpty())
            assertNull(phone.secrets.read(SecretItem.READ_KEY))
        }

    @Test
    fun `an enrolment whose answer was lost is repeated without a second device`() =
        runBlocking {
            val fake = FakeEngine()
            var dropAnswer = true
            // The vault enrolled the device, then the app was ended before it stored the answer.
            val engine =
                object : Engine by fake {
                    override fun enrol(
                        request: EnrolRequest,
                        tokens: TokenProvider,
                    ): Enrolled {
                        val enrolled = fake.enrol(request, tokens)
                        if (dropAnswer) throw IllegalStateException("ended")
                        return enrolled
                    }
                }
            val phone = Phone()
            val setup = open(phone, engine)
            setup.createArchive()
            val key = setup.view.value.newArchiveKey!!
            setup.pasteBack(key, ownCopy = false)
            runCatching { setup.enrol() }
            assertEquals(SetupStep.REVIEW, phone.records.read()?.step)

            dropAnswer = false
            open(phone, engine).let {
                it.review()
                it.enrol()
            }

            assertEquals(SetupStep.SIGNAL, phone.records.read()?.step)
            assertEquals(1, fake.archive(fake.parseArchiveKey(key).anchor)!!.devices.size)
        }

    @Test
    fun `a sign-in that already has an archive is led to paste its key, and another archive's key is refused`() =
        runBlocking {
            val engine =
                FakeEngine(FakeScript(existingArchive = FakeScript.ExistingArchive(existingKey, createdAtMs = 0)))
            val phone = Phone()
            val setup = open(phone, engine)
            assertEquals(
                1,
                setup.view.value.archives
                    ?.size,
            )

            setup.pasteExisting(FakeEngine.ARCHIVE_KEY_PREFIX + "ffffffffffffffffffffffff")
            assertEquals("This key belongs to another archive.", setup.view.value.error)
            assertEquals(SetupStep.ARCHIVE, setup.view.value.step)

            setup.pasteExisting(existingKey)
            assertEquals(SetupStep.REVIEW, setup.view.value.step)
            assertTrue(
                setup.view.value.review!!
                    .archive.exists,
            )
        }

    @Test
    fun `enrolment waits for an answer for every other watched device and applies it`() =
        runBlocking {
            val other = DeviceInfo("0f".repeat(16), "Inkluse for iPhone", 0, watched = true, revoked = false, 1, 1, 212)
            val engine =
                FakeEngine(
                    FakeScript(
                        existingArchive =
                            FakeScript.ExistingArchive(
                                existingKey,
                                createdAtMs = 0,
                                devices = listOf(other),
                            ),
                    ),
                )
            val phone = Phone()
            val setup = open(phone, engine)
            setup.pasteExisting(existingKey)
            assertFalse(
                setup.view.value.review!!
                    .complete,
            )

            setup.enrol()
            assertEquals("no answer, nothing signed", SetupStep.REVIEW, setup.view.value.step)

            setup.answer(other.id, DeviceAnswer.LOST)
            setup.enrol()

            val archive = engine.archive(engine.parseArchiveKey(existingKey).anchor)!!
            assertEquals(SetupStep.SIGNAL, setup.view.value.step)
            assertTrue("listed as revoked", archive.devices.single { it.id == other.id }.revoked)
            assertEquals("a revocation starts a new generation", 3L, archive.generation)
        }

    @Test
    fun `a device key without state starts over and the old device is no longer watched`() =
        runBlocking {
            val engine =
                FakeEngine(FakeScript(existingArchive = FakeScript.ExistingArchive(existingKey, createdAtMs = 0)))
            val phone = Phone()
            open(phone, engine).let {
                it.pasteExisting(existingKey)
                it.enrol()
            }
            val oldDevice = phone.records.read()!!.deviceId!!
            // The app was installed again: its files are gone, a device key outlived them.
            phone.records.clear()

            val setup = open(phone, engine)
            assertNull(phone.secrets.read(SecretItem.READ_KEY))
            setup.pasteExisting(existingKey)
            assertTrue(
                "the old device needs no answer",
                setup.view.value.review!!
                    .complete,
            )
            setup.enrol()

            val devices = engine.archive(engine.parseArchiveKey(existingKey).anchor)!!.devices
            assertEquals(2, devices.size)
            assertFalse(devices.single { it.id == oldDevice }.watched)
            assertTrue(devices.single { it.id != oldDevice }.watched)
        }

    @Test
    fun `state without its keys is wiped and setup starts from the beginning`() {
        val engine = FakeEngine()
        val phone = Phone()
        phone.records.write(SetupRecord(step = SetupStep.DONE, anchor = "a", deviceId = "d", folder = "content://x"))

        val setup = open(phone, engine)

        assertEquals(SetupStep.ARCHIVE, setup.view.value.step)
        assertNull(phone.records.read()?.folder)
    }

    @Test
    fun `Signal's recovery key is taken as a person pastes it, and a wrong length stores nothing`() =
        runBlocking {
            val engine = FakeEngine()
            val phone = Phone()
            val setup = open(phone, engine)
            val grouped = FakeEngine.SAMPLE_RECOVERY_KEY
            val pastes =
                listOf(
                    grouped,
                    grouped.uppercase(),
                    grouped.replace(" ", ""),
                    grouped.chunked(20).joinToString("\n") + "\n",
                    "  $grouped  ",
                )
            val stored =
                pastes.map { paste ->
                    phone.secrets.delete(SecretItem.SIGNAL_BACKUP_KEY)
                    setup.recoveryKey(paste)
                    assertNull("refused: $paste", setup.view.value.error)
                    assertTrue(setup.view.value.recoveryKeyStored)
                    phone.secrets.read(SecretItem.SIGNAL_BACKUP_KEY)!!.toList()
                }
            assertEquals("every way of pasting the same key gives the same backup key", 1, stored.toSet().size)

            phone.secrets.delete(SecretItem.SIGNAL_BACKUP_KEY)
            setup.recoveryKey(grouped.dropLast(1))
            assertNotNull(setup.view.value.error)
            assertNull(phone.secrets.read(SecretItem.SIGNAL_BACKUP_KEY))
        }

    /** A store whose next read of one item fails, as a Keystore read does that the platform refuses for the moment. */
    private class RefusingOnce(
        private val base: InMemorySecretStore,
        private val refused: SecretItem,
    ) : SecretStore by base {
        private var done = false

        override fun read(item: SecretItem): ByteArray? {
            if (item == refused && !done) {
                done = true
                throw SecretStoreException("refused")
            }
            return base.read(item)
        }
    }

    /** A phone enrolled through the setup steps, at the Signal step, with Signal's key stored. */
    private fun enrolledPhone(engine: Engine): Phone {
        val phone = Phone()
        runBlocking {
            val setup = open(phone, engine)
            setup.createArchive()
            setup.pasteBack(setup.view.value.newArchiveKey!!, ownCopy = false)
            setup.enrol()
            setup.recoveryKey(FakeEngine.SAMPLE_RECOVERY_KEY)
        }
        assertEquals(SetupStep.SIGNAL, phone.records.read()?.step)
        return phone
    }

    private fun setup(
        engine: Engine,
        secrets: SecretStore,
        records: SetupRecordStore,
        stateDir: String = "/state",
        runActive: Boolean = false,
        clock: () -> Long = System::currentTimeMillis,
    ) = Setup(
        engine,
        secrets,
        records,
        tokens,
        { "https://vault.invalid" },
        stateDir,
        Dispatchers.Unconfined,
        runActive = { runActive },
        forgetDevice = { forget(engine, stateDir) },
        clock = clock,
    )

    /** The library's forgetting of the device, as the app hands it to setup. */
    private fun forget(
        engine: Engine,
        stateDir: String,
    ): Boolean {
        engine.importer(stateDir, "Inkluse for Android test").forgetDevice()
        return true
    }

    @Test
    fun `a key that cannot be read once is not erased`() {
        val engine = FakeEngine()
        val phone = enrolledPhone(engine)

        val refused = setup(engine, RefusingOnce(phone.secrets, SecretItem.READ_KEY), phone.records)
        refused.start(byScreen = true)

        assertTrue("the device key is still on the phone", phone.secrets.has(SecretItem.DEVICE))
        assertTrue("the read key is still on the phone", phone.secrets.has(SecretItem.READ_KEY))
        assertTrue("Signal's backup key is still on the phone", phone.secrets.has(SecretItem.SIGNAL_BACKUP_KEY))
        assertEquals(SetupStep.SIGNAL, phone.records.read()?.step)
        assertTrue("the screen says the keys cannot be read", refused.view.value.unreadable)

        refused.start(byScreen = true)
        assertFalse("once the read succeeds, setup goes on", refused.view.value.unreadable)
        assertEquals(SetupStep.SIGNAL, refused.view.value.step)
    }

    @Test
    fun `a process no screen started erases nothing, even with a key missing`() {
        val engine = FakeEngine()
        val phone = enrolledPhone(engine)
        phone.secrets.delete(SecretItem.READ_KEY)

        setup(engine, phone.secrets, phone.records).start(byScreen = false)

        assertTrue(phone.secrets.has(SecretItem.DEVICE))
        assertTrue(phone.secrets.has(SecretItem.SIGNAL_BACKUP_KEY))
        assertEquals(SetupStep.SIGNAL, phone.records.read()?.step)
    }

    @Test
    fun `an archive key that cannot be read on a locked phone erases nothing`() =
        runBlocking {
            val engine = FakeEngine()
            val phone = Phone()
            open(phone, engine).createArchive()
            val shown = phone.secrets.read(SecretItem.ARCHIVE_KEY_INTERIM)

            val locked = setup(engine, RefusingOnce(phone.secrets, SecretItem.ARCHIVE_KEY_INTERIM), phone.records)
            locked.start(byScreen = true)

            assertTrue(locked.view.value.unreadable)
            assertEquals(SetupStep.NEW_ARCHIVE_KEY, phone.records.read()?.step)
            assertTrue(phone.secrets.has(SecretItem.DEVICE))
            assertEquals(shown?.toList(), phone.secrets.read(SecretItem.ARCHIVE_KEY_INTERIM)?.toList())
        }

    @Test
    fun `a setup record that cannot be read erases nothing`() {
        val engine = FakeEngine()
        val phone = enrolledPhone(engine)
        val unreadable =
            object : SetupRecordStore by phone.records {
                override fun read(): SetupRecord? = throw SetupRecordException("damaged")
            }

        val setup = setup(engine, phone.secrets, unreadable)
        setup.start(byScreen = true)

        assertTrue(setup.view.value.unreadable)
        assertTrue(phone.secrets.has(SecretItem.DEVICE))
        assertTrue(phone.secrets.has(SecretItem.READ_KEY))
    }

    @Test
    fun `ending the app at the end of enrolment keeps the enrolled device`() {
        val engine = FakeEngine()
        val secrets = InMemorySecretStore()
        val base = InMemorySetupRecordStore()
        var ended = false
        // The app is ended at the write that records the step after enrolment.
        val records =
            object : SetupRecordStore by base {
                override fun write(record: SetupRecord) {
                    if (record.step == SetupStep.SIGNAL && !ended) {
                        ended = true
                        throw IllegalStateException("ended")
                    }
                    base.write(record)
                }
            }
        runBlocking {
            val setup = setup(engine, secrets, records)
            setup.start(byScreen = true)
            setup.signedIn()
            setup.createArchive()
            setup.pasteBack(setup.view.value.newArchiveKey!!, ownCopy = false)
            runCatching { setup.enrol() }
        }
        assertTrue("the app was ended inside enrolment", ended)
        val enrolledAs =
            engine
                .archive(base.read()!!.anchor!!)!!
                .devices
                .single()
                .id

        setup(engine, secrets, records).start(byScreen = true)

        assertTrue("the device the archive lists still has its key", secrets.has(SecretItem.DEVICE))
        assertEquals(enrolledAs, DeviceKeysCodec.decode(secrets.read(SecretItem.DEVICE))?.deviceId)
        assertTrue("its read key is still on the phone", secrets.has(SecretItem.READ_KEY))
    }

    @Test
    fun `an enrolled phone erases an archive key left over from enrolment`() {
        val engine = FakeEngine()
        val phone = enrolledPhone(engine)
        phone.secrets.write(SecretItem.ARCHIVE_KEY_INTERIM, "left over".toByteArray())

        setup(engine, phone.secrets, phone.records).start(byScreen = false)

        assertFalse(phone.secrets.has(SecretItem.ARCHIVE_KEY_INTERIM))
    }

    @Test
    fun `the paste back refuses the copy the screen made`() =
        runBlocking {
            val engine = FakeEngine()
            val phone = Phone()
            val setup = open(phone, engine)
            setup.createArchive()
            val key = setup.view.value.newArchiveKey!!

            setup.pasteBack(key, ownCopy = true)

            assertEquals(Setup.OWN_COPY, setup.view.value.error)
            assertEquals(SetupStep.NEW_ARCHIVE_KEY, phone.records.read()?.step)

            setup.pasteBack(key, ownCopy = false)
            assertEquals(SetupStep.REVIEW, phone.records.read()?.step)
        }

    @Test
    fun `back from a new archive key keeps it, and creating the archive again shows the same one`() =
        runBlocking {
            val engine = FakeEngine()
            val phone = Phone()
            val setup = open(phone, engine)
            setup.createArchive()
            val shown = setup.view.value.newArchiveKey

            setup.backToArchives()

            assertEquals(SetupStep.ARCHIVE, phone.records.read()?.step)
            assertNull("the key is not shown on the choice", setup.view.value.newArchiveKey)
            setup.createArchive()
            assertEquals(shown, setup.view.value.newArchiveKey)
            assertEquals(shown, open(phone, engine).view.value.newArchiveKey)
        }

    @Test
    fun `back from the review of a new archive keeps its key too, and an existing archive's key is forgotten`() =
        runBlocking {
            val engine = FakeEngine()
            val phone = Phone()
            val setup = open(phone, engine)
            setup.createArchive()
            val shown = setup.view.value.newArchiveKey!!
            setup.pasteBack(shown, ownCopy = false)
            assertFalse(
                setup.view.value.review!!
                    .archive.exists,
            )

            setup.backToArchives()
            setup.createArchive()
            assertEquals(shown, setup.view.value.newArchiveKey)

            val existing =
                FakeEngine(FakeScript(existingArchive = FakeScript.ExistingArchive(existingKey, 0)))
            val other = Phone()
            val pasting = open(other, existing)
            pasting.pasteExisting(existingKey)
            assertTrue(
                pasting.view.value.review!!
                    .archive.exists,
            )
            pasting.backToArchives()
            assertFalse(other.secrets.has(SecretItem.ARCHIVE_KEY_INTERIM))
        }

    @Test
    fun `the invite field comes back at the review only once the server refused the code`() =
        runBlocking {
            val engine = FakeEngine(FakeScript(inviteRequired = "invite-1"))
            val phone = Phone()
            val setup = open(phone, engine)
            setup.invite("not-it")
            setup.createArchive()
            setup.pasteBack(setup.view.value.newArchiveKey!!, ownCopy = false)
            assertFalse("the code typed at the choice is not asked for again", setup.view.value.inviteRefused)

            setup.enrol()
            assertTrue(setup.view.value.inviteRefused)

            setup.invite("invite-1")
            setup.enrol()
            assertFalse(setup.view.value.inviteRefused)
            assertEquals(SetupStep.SIGNAL, phone.records.read()?.step)
        }

    @Test
    fun `a store that cannot write is said, and setup stays where it was`() =
        runBlocking {
            val engine = FakeEngine()
            val phone = Phone()
            val failing =
                object : SecretStore by phone.secrets {
                    override fun write(
                        item: SecretItem,
                        bytes: ByteArray,
                    ) = throw SecretStoreException("keystore refused")
                }
            val setup = setup(engine, failing, phone.records)
            setup.start(byScreen = true)
            setup.signedIn()

            setup.createArchive()

            assertEquals(Setup.STORE_FAILED, setup.view.value.error)
            assertEquals(SetupStep.ARCHIVE, phone.records.read()?.step)
        }

    @Test
    fun `setting the phone up again erases its device and keeps the device-list memory`() =
        runBlocking<Unit> {
            val engine =
                FakeEngine(FakeScript(existingArchive = FakeScript.ExistingArchive(existingKey, createdAtMs = 0)))
            val phone = Phone()
            val state = Files.createTempDirectory("state").toFile()
            File(state, "writer").mkdirs()
            for (name in listOf("writer/outbox", "index.db", "import.json", "passes.json", "memory.json")) {
                File(state, name).writeText("{}")
            }
            val setup = setup(engine, phone.secrets, phone.records, state.path)
            setup.start(byScreen = true)
            setup.signedIn()
            setup.pasteExisting(existingKey)
            setup.enrol()
            setup.folderChosen("content://tree")
            setup.recoveryKey(FakeEngine.SAMPLE_RECOVERY_KEY)
            val revoked = phone.records.read()!!.deviceId!!
            engine.revoke(engine.parseArchiveKey(existingKey).anchor, revoked)

            setup.startOver()

            assertFalse(phone.secrets.has(SecretItem.DEVICE))
            assertFalse(phone.secrets.has(SecretItem.READ_KEY))
            assertTrue("Signal's key stays", phone.secrets.has(SecretItem.SIGNAL_BACKUP_KEY))
            assertEquals("Signal's folder stays", "content://tree", phone.records.read()?.folder)
            assertEquals("the library forgot the device", listOf("memory.json"), state.list()!!.toList())
            assertEquals(SetupStep.ARCHIVE, setup.view.value.step)

            setup.pasteExisting(existingKey)
            assertTrue(
                "the revoked device needs no answer",
                setup.view.value.review!!
                    .complete,
            )
            setup.enrol()
            val devices = engine.archive(engine.parseArchiveKey(existingKey).anchor)!!.devices
            assertEquals(2, devices.size)
            assertTrue(devices.single { it.id != revoked }.watched)
            state.deleteRecursively()
        }

    @Test
    fun `setting the phone up again waits for a running import`() =
        runBlocking {
            val engine = FakeEngine()
            val phone = enrolledPhone(engine)
            val setup = setup(engine, phone.secrets, phone.records, runActive = true)

            setup.startOver()

            assertEquals(EngineMessages.BUSY, setup.view.value.error)
            assertTrue(phone.secrets.has(SecretItem.DEVICE))
            assertTrue(phone.secrets.has(SecretItem.READ_KEY))
        }

    @Test
    fun `the Signal step checks again only while Signal writes or a failure passes by itself`() {
        fun outcome(
            result: RunResult,
            reason: RunReason?,
        ) = RunOutcome(result, reason, null, null)

        assertTrue(SignalChecks.again(outcome(RunResult.WAITING, RunReason.NO_BACKUP)))
        assertTrue(SignalChecks.again(outcome(RunResult.WAITING, RunReason.SIGNAL_STILL_WRITING)))
        assertTrue(SignalChecks.again(outcome(RunResult.FAILED, RunReason.VAULT_UNREACHABLE)))
        assertFalse(
            "a wrong key waits for another one",
            SignalChecks.again(outcome(RunResult.FAILED, RunReason.WRONG_SIGNAL_KEY)),
        )
        assertFalse(SignalChecks.again(outcome(RunResult.FAILED, RunReason.CANNOT_READ_FOLDER)))
        assertFalse("the first look", SignalChecks.again(outcome(RunResult.OK, null)))
    }
}
