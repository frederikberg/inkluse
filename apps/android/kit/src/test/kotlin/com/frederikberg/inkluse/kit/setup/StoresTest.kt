package com.frederikberg.inkluse.kit.setup

import com.frederikberg.inkluse.kit.auth.SecretStoreException
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.File
import java.nio.file.Files
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/** What each store answers for an item that is there, one that is not, and one that cannot be read. */
class StoresTest {
    private val dir: File = Files.createTempDirectory("stores").toFile()
    private val key: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    @After
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun store(platform: () -> SecretKey = { key }) = SealedSecretStore(dir) { platform() }

    @Test
    fun `a sealed item that is not there reads as absent`() {
        assertNull(store().read(SecretItem.READ_KEY))
    }

    @Test
    fun `a sealed item the platform refuses to open is unreadable, not absent`() {
        store().write(SecretItem.READ_KEY, "read".toByteArray())

        assertThrows(SecretStoreException::class.java) {
            store { throw IllegalStateException("keystore locked") }.read(SecretItem.READ_KEY)
        }
        assertEquals("read", store().read(SecretItem.READ_KEY)?.decodeToString())
    }

    @Test
    fun `a sealed item under another key, altered or cut short is unreadable, not absent`() {
        store().write(SecretItem.READ_KEY, "read".toByteArray())
        val other = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        assertThrows(SecretStoreException::class.java) { store { other }.read(SecretItem.READ_KEY) }

        val file = File(dir, "read-key.sealed")
        file.writeBytes(file.readBytes().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() })
        assertThrows(SecretStoreException::class.java) { store().read(SecretItem.READ_KEY) }

        file.writeBytes(ByteArray(5))
        assertThrows(SecretStoreException::class.java) { store().read(SecretItem.READ_KEY) }
    }

    @Test
    fun `a write the platform refuses throws instead of passing for stored`() {
        assertThrows(SecretStoreException::class.java) {
            store { throw IllegalStateException("keystore refused") }.write(SecretItem.READ_KEY, "read".toByteArray())
        }
        assertNull(store().read(SecretItem.READ_KEY))
    }

    @Test
    fun `a setup record is absent only when its file is`() {
        val file = File(dir, "setup.json")
        val records = FileSetupRecordStore(file)
        assertNull(records.read())

        file.writeText("{\"step\":")
        assertThrows(SetupRecordException::class.java) { records.read() }
    }

    @Test
    fun `a setup record written by a later version still reads`() {
        val file = File(dir, "setup.json")
        file.writeText("""{"step":"DONE","anchor":"a","deviceId":"d","laterField":{"x":1}}""")

        val record = FileSetupRecordStore(file).read()

        assertEquals(SetupRecord(step = SetupStep.DONE, anchor = "a", deviceId = "d"), record)
    }
}
