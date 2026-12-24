import com.frederikberg.inkluse.mobile.Importer
import com.frederikberg.inkluse.mobile.MobileException
import com.frederikberg.inkluse.mobile.RunKeys
import com.frederikberg.inkluse.mobile.RunReason
import com.frederikberg.inkluse.mobile.RunResult
import com.frederikberg.inkluse.mobile.Source
import com.frederikberg.inkluse.mobile.SourceEntry
import com.frederikberg.inkluse.mobile.SourceException
import com.frederikberg.inkluse.mobile.myArchives
import com.frederikberg.inkluse.mobile.newArchiveKey
import com.frederikberg.inkluse.mobile.parseArchiveKey
import com.frederikberg.inkluse.mobile.pathSource
import com.frederikberg.inkluse.mobile.sameArchiveKey
import com.frederikberg.inkluse.mobile.signalBackupKey
import java.nio.file.Files
import java.time.Duration
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// The calls that need no vault, and the errors an app maps.

class EmptySource : Source {
    override fun list(dir: String) = emptyList<SourceEntry>()

    override fun openFd(path: String): Int = throw SourceException.NotFound()
}

class SurfaceTest {
    @Test
    fun archiveKeysAreMadeCheckedAndCompared() {
        val key = newArchiveKey()
        assertEquals(128, parseArchiveKey(key).anchor.length)
        assertTrue(sameArchiveKey(key, " $key\n"))
        assertFalse(sameArchiveKey(key, newArchiveKey()))
        assertFalse(sameArchiveKey(key, "not a key"))
        assertFailsWith<MobileException.InvalidKey> { parseArchiveKey(key.dropLast(1)) }
        assertFailsWith<MobileException.InvalidRecoveryKey> { signalBackupKey("too short") }
    }

    @Test
    fun aNewStateDirectoryHasNoStatusAndRefusesAnInvalidReadKey() {
        val dir = Files.createTempDirectory("state").toString()
        Importer(dir, "Inkluse JVM test").use { importer ->
            val status = importer.status(Instant.now())
            assertNull(status.lastResult)
            assertNull(status.notify.notRunningAt)
            val keys = RunKeys("not a read key", byteArrayOf(), ByteArray(32))
            assertFailsWith<MobileException.InvalidKey> {
                importer.run(keys, EmptySource(), SignIn("t"), Phases(), IMPORT)
            }
            // The refused import is what the status says, and it notifies.
            val failed = importer.status(Instant.now())
            assertEquals(RunResult.FAILED to RunReason.INVALID_KEY, failed.lastResult to failed.reason)
            assertEquals(RunReason.INVALID_KEY, failed.notify.needsYou)
            assertNotNull(failed.notify.needsYouAt)
            assertTrue(failed.notify.repeatEvery > Duration.ZERO)
            assertNotNull(failed.diagnostic)
        }
    }

    @Test
    fun aRunTheAppDidNotStartIsWhatTheStatusSays() {
        val dir = Files.createTempDirectory("state").toString()
        Importer(dir, "Inkluse JVM test").use { importer ->
            assertTrue(importer.status(Instant.now()).notify.setupReminderAfter > Duration.ZERO)
            importer.rememberFailure(RunReason.SIGNED_OUT, "no sign-in stored")
            val status = importer.status(Instant.now())
            assertEquals(RunResult.FAILED to RunReason.SIGNED_OUT, status.lastResult to status.reason)
            assertEquals(RunReason.SIGNED_OUT, status.notify.needsYou)
            assertNull(status.archiveFull)
        }
    }

    @Test
    fun plainHttpIsRefusedOffThisDevice() {
        assertFailsWith<MobileException.InvalidAddress> {
            myArchives("http://inkluse.example.org", SignIn("t"))
        }
    }

    @Test
    fun pathSourceListsAndOpens() {
        val dir = Files.createTempDirectory("signal")
        Files.writeString(dir.resolve("main"), "four")
        val source = pathSource(dir.toString())
        assertEquals(listOf(SourceEntry("main", 4u, false)), source.list(""))
        assertTrue(source.openFd("main") >= 0)
        assertFailsWith<SourceException.NotFound> { source.openFd("absent") }
    }
}
