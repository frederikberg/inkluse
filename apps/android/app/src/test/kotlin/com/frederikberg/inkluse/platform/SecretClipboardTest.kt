package com.frederikberg.inkluse.platform

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class SecretClipboardTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val clipboard = SecretClipboard(context)

    @Test
    fun `a paste-back tells the app's own copy from one another app made`() {
        clipboard.copySecret(SecretClipboard.ARCHIVE_KEY_LABEL, "key")
        assertEquals(
            SecretClipboard.Pasted("key", ownCopy = true),
            clipboard.pasteBack(SecretClipboard.ARCHIVE_KEY_LABEL),
        )

        context
            .getSystemService(ClipboardManager::class.java)
            .setPrimaryClip(ClipData.newPlainText("1Password", "key"))
        assertEquals(
            SecretClipboard.Pasted("key", ownCopy = false),
            clipboard.pasteBack(SecretClipboard.ARCHIVE_KEY_LABEL),
        )

        clipboard.clear()
        assertNull(clipboard.pasteBack(SecretClipboard.ARCHIVE_KEY_LABEL))
    }
}
