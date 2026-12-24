package com.frederikberg.inkluse.kit.keys

import com.frederikberg.inkluse.kit.engine.DeviceInfo
import com.frederikberg.inkluse.kit.engine.FakeEngine
import com.frederikberg.inkluse.kit.engine.FakeScript
import com.frederikberg.inkluse.kit.engine.OtherDeviceAction
import com.frederikberg.inkluse.kit.engine.TokenProvider
import com.frederikberg.inkluse.kit.setup.InMemorySecretStore
import com.frederikberg.inkluse.kit.setup.InMemorySetupRecordStore
import com.frederikberg.inkluse.kit.setup.SecretItem
import com.frederikberg.inkluse.kit.setup.SetupRecord
import com.frederikberg.inkluse.kit.setup.SetupStep
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class KeysTest {
    private val tokens = TokenProvider { "token" }
    private val other = DeviceInfo("0f".repeat(16), "Inkluse for iPhone", 0, watched = true, revoked = false, 1, 1, 212)
    private val key = FakeEngine.ARCHIVE_KEY_PREFIX + "0123456789abcdef01234567"
    private val anotherArchive = FakeEngine.ARCHIVE_KEY_PREFIX + "ffffffffffffffffffffffff"
    private val engine =
        FakeEngine(
            FakeScript(existingArchive = FakeScript.ExistingArchive(key, createdAtMs = 0, devices = listOf(other))),
        )
    private val anchor = engine.parseArchiveKey(key).anchor
    private val secrets = InMemorySecretStore().apply { write(SecretItem.READ_KEY, "read-key-before".toByteArray()) }

    private fun keys(runActive: Boolean = false) =
        Keys(
            engine,
            secrets,
            InMemorySetupRecordStore(SetupRecord(step = SetupStep.DONE, anchor = anchor)),
            tokens,
            { "https://vault.invalid" },
            "/state",
            Dispatchers.Unconfined,
        ) { runActive }

    private fun readKey() = secrets.read(SecretItem.READ_KEY)?.decodeToString()

    @Test
    fun `leaving the Keys screen forgets the archive key of the device list`() =
        runBlocking {
            val keys = keys()
            keys.act(OwnerAct.DEVICES, key)
            assertNotNull(keys.view.value.devices)

            keys.leave()
            keys.retire(other.id, OtherDeviceAction.REVOKE)

            assertNull("the device list is closed", keys.view.value.devices)
            assertTrue(
                "nothing was signed without the archive key pasted again",
                engine.writes.none { it.startsWith("retire") },
            )
        }

    @Test
    fun `every owner act refuses the key of another archive`() =
        runBlocking {
            val keys = keys()
            for (act in OwnerAct.entries) {
                keys.act(act, anotherArchive)
                assertNotNull("$act is refused", keys.view.value.error)
            }
            assertTrue("nothing was signed", engine.writes.isEmpty())
            assertEquals("read-key-before", readKey())
            assertNull(keys.view.value.devices)
        }

    @Test
    fun `a new read key waits while a run is active`() =
        runBlocking {
            val keys = keys(runActive = true)

            keys.act(OwnerAct.NEW_READ_KEY, key)

            assertEquals(Keys.NEW_KEY_WAITS, keys.view.value.error)
            assertTrue(engine.writes.isEmpty())
            assertEquals("read-key-before", readKey())
        }

    @Test
    fun `lost or stolen waits while a run is active`() =
        runBlocking {
            val keys = keys(runActive = true)
            keys.act(OwnerAct.DEVICES, key)

            keys.retire(other.id, OtherDeviceAction.REVOKE)

            assertEquals(Keys.NEW_KEY_WAITS, keys.view.value.error)
            assertTrue(engine.writes.isEmpty())
        }

    @Test
    fun `a revocation replaces the read key with one of the new generation`() =
        runBlocking {
            val keys = keys()
            keys.act(OwnerAct.DEVICES, key)

            keys.retire(other.id, OtherDeviceAction.REVOKE)

            val generation = engine.archive(anchor)!!.generation
            assertNotEquals("read-key-before", readKey())
            assertTrue("the stored read key is of generation $generation", readKey()!!.endsWith("-g$generation"))
        }
}
