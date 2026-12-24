import com.frederikberg.inkluse.mobile.EnrolRequest
import com.frederikberg.inkluse.mobile.Importer
import com.frederikberg.inkluse.mobile.OtherDeviceAction
import com.frederikberg.inkluse.mobile.RunKeys
import com.frederikberg.inkluse.mobile.RunListener
import com.frederikberg.inkluse.mobile.RunMode
import com.frederikberg.inkluse.mobile.RunPhase
import com.frederikberg.inkluse.mobile.RunReason
import com.frederikberg.inkluse.mobile.RunResult
import com.frederikberg.inkluse.mobile.TokenProvider
import com.frederikberg.inkluse.mobile.enrol
import com.frederikberg.inkluse.mobile.issueReadKey
import com.frederikberg.inkluse.mobile.look
import com.frederikberg.inkluse.mobile.myArchives
import com.frederikberg.inkluse.mobile.newDevice
import com.frederikberg.inkluse.mobile.parseArchiveKey
import com.frederikberg.inkluse.mobile.pathSource
import com.frederikberg.inkluse.mobile.retire
import com.frederikberg.inkluse.mobile.rotate
import com.frederikberg.inkluse.mobile.signalBackupKey
import java.io.BufferedReader
import java.io.BufferedWriter
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant
import java.util.Collections
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// A phone's whole life against the mock vault, through the generated Kotlin only: setup, a check,
// a cancelled run and the run that continues it, a second night, and the owner acts. The archive
// it leaves is compared with the one the import library makes of the same nights when called
// directly (examples/fixture-vault.rs, built by scripts/mobile/build-host.sh).

/** The fixture process: a synthetic Signal folder and the mock vault. */
class Fixture(dir: Path) : AutoCloseable {
    private val process =
        ProcessBuilder(System.getProperty("fixtureVault"), dir.toString())
            .redirectError(ProcessBuilder.Redirect.INHERIT)
            .start()
    private val input: BufferedWriter = process.outputStream.bufferedWriter()
    private val output: BufferedReader = process.inputStream.bufferedReader()
    private val hello: String = output.readLine() ?: error("the fixture did not start")

    /** A string field of the first line. */
    operator fun get(key: String): String =
        Regex("\"$key\":\"([^\"]*)\"").find(hello)?.groupValues?.get(1) ?: error("no $key in $hello")

    /** One command and its answer line. */
    fun ask(command: String): String {
        input.write(command + "\n")
        input.flush()
        return output.readLine() ?: error("the fixture ended at $command")
    }

    override fun close() {
        input.close()
        process.waitFor()
    }
}

class SignIn(private val token: String) : TokenProvider {
    val refreshes = Collections.synchronizedList(mutableListOf<Boolean>())

    override fun token(forceRefresh: Boolean): String {
        refreshes += forceRefresh
        return token
    }

    override fun deviceName() = "JVM"
}

/** Records the phases of a run and calls [onPhase] at the start of each. */
class Phases(private val onPhase: (RunPhase) -> Unit = {}) : RunListener {
    val seen = Collections.synchronizedSet(mutableSetOf<RunPhase>())

    override fun progress(
        phase: RunPhase,
        done: ULong,
        total: ULong,
        bytesSent: ULong,
        bytesTotal: ULong,
    ) {
        if (seen.add(phase)) onPhase(phase)
    }
}

val IMPORT = RunMode.Import(meteredOk = true, budgetSeconds = null, pastBreaker = false, skipDisappearing = false)

class ImportTest {
    @Test
    fun aPhoneImportsTwoNightsWithACancelInBetween() {
        val dir = Files.createTempDirectory("import")
        Fixture(dir).use { f ->
            val vault = f["vault_url"]
            val archiveKey = f["archive_key"]
            val tokens = SignIn(f["token"])
            val source = pathSource(f["phone"])

            // Setup: the archive does not exist; enrolling creates it with this device.
            val device = newDevice()
            val backupKey = signalBackupKey(f["recovery_key"])
            assertEquals(32, backupKey.size)
            assertEquals(emptyList(), myArchives(vault, tokens))
            assertFalse(look(vault, archiveKey, tokens).exists)
            val state = dir.resolve("state").toString()
            val enrolled = enrol(EnrolRequest(vault, archiveKey, device.deviceSecret, state, emptyList()), tokens)
            assertEquals(device.deviceId, enrolled.deviceId)
            assertEquals(1u, enrolled.generation)
            val anchor = parseArchiveKey(archiveKey).anchor
            assertEquals(listOf(anchor to "admin"), myArchives(vault, tokens).map { it.anchor to it.role })
            val listed = look(vault, archiveKey, tokens).devices.single()
            assertEquals(device.deviceId, listed.id)
            assertTrue(listed.watched && !listed.revoked)

            Importer(state, "Inkluse JVM test").use { importer ->
                assertNull(importer.status(Instant.now()).lastResult)
                val keys = RunKeys(enrolled.readKey, device.deviceSecret, backupKey)
                f.ask("night 1")

                // A cancel before the run starts ends that run and no later one.
                importer.cancel()
                val early = importer.run(keys, source, tokens, Phases(), IMPORT)
                assertEquals(RunResult.UNFINISHED to RunReason.CANCELLED, early.result to early.reason)

                // A check reads the snapshot and uploads nothing.
                val check = importer.run(keys, source, tokens, Phases(), RunMode.Check)
                val first = assertNotNull(check.report.firstLook, "$check")
                assertTrue(first.messages > 0u && first.chats > 0u)
                assertTrue("\"identities\":[]" in f.ask("archive"))

                // Cancelled as the text phase starts; the next run continues to the end.
                val cut = importer.run(keys, source, tokens, Phases { if (it == RunPhase.TEXT) importer.cancel() }, IMPORT)
                assertEquals(RunResult.UNFINISHED to RunReason.CANCELLED, cut.result to cut.reason)
                val all = Phases()
                val one = importer.run(keys, source, tokens, all, IMPORT)
                assertEquals(RunResult.OK, one.result, "$one")
                assertEquals(RunPhase.entries.toSet(), all.seen.toSet())
                assertTrue(one.report.mediaUploaded > 0u && one.report.bytesSent > 0u, "$one")
                assertEquals(f.ask("reference 1"), f.ask("archive"))

                // Night 2: five new messages, three changed, and the file Signal never downloaded on
                // night 1, which its message now names by its hash.
                f.ask("night 2")
                val two = importer.run(keys, source, tokens, Phases(), IMPORT)
                assertEquals(RunResult.OK, two.result, "$two")
                assertEquals(5uL to 4uL, two.report.messagesNew to two.report.messagesChanged)
                assertEquals(f.ask("reference 2"), f.ask("archive"))

                val status = importer.status(Instant.now())
                assertEquals(RunResult.OK, status.lastResult)
                assertNull(status.reason)
                assertNotNull(status.phoneClock)
                assertEquals(two.report.snapshotWrittenAt, status.sourceClock)
                assertTrue(status.notify.notRunningAt!! > status.phoneClock!!)
                assertNull(status.notify.needsYou)
            }
            assertFalse(true in tokens.refreshes)

            // The owner acts: a read key, a second device out of use, a new generation.
            assertTrue(issueReadKey(vault, archiveKey, state, tokens).startsWith("inkluse-read-key-1"))
            val other = newDevice()
            val otherState = dir.resolve("other").toString()
            enrol(EnrolRequest(vault, archiveKey, other.deviceSecret, otherState, emptyList()), tokens)
            val retired = retire(vault, archiveKey, state, other.deviceId, OtherDeviceAction.STOP_WATCHING, tokens)
            assertEquals(listOf(true, false), retired.devices.map { it.watched })
            rotate(vault, archiveKey, state, tokens)
            assertEquals(2u, look(vault, archiveKey, tokens).generation)
        }
    }
}
