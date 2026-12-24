package com.frederikberg.inkluse.platform

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle

/**
 * The clipboard as the key screens use it. A copied key is marked sensitive, so the system hides it in
 * its clipboard preview and keyboards leave it out of their suggestions. A paste reads the text and,
 * once the screen has accepted it, [clear] empties the clipboard.
 */
class SecretClipboard(
    context: Context,
) {
    companion object {
        const val ARCHIVE_KEY_LABEL = "Inkluse archive key"
        const val READ_KEY_LABEL = "Inkluse read key"
    }

    private val clipboard = context.getSystemService(ClipboardManager::class.java)

    /** Copies [text] under [label], marked sensitive. */
    fun copySecret(
        label: String,
        text: String,
    ) {
        val clip = ClipData.newPlainText(label, text)
        clip.description.extras = PersistableBundle().apply { putBoolean(sensitiveExtra(), true) }
        clipboard.setPrimaryClip(clip)
    }

    /** The clipboard's text and whether it is still a copy this app made under [ownLabel]. */
    data class Pasted(
        val text: String,
        val ownCopy: Boolean,
    )

    /**
     * The clipboard's text for a paste-back, or null when it holds none. A copy this app made carries
     * [ownLabel]; one from a password manager carries that app's label or none.
     */
    fun pasteBack(ownLabel: String): Pasted? {
        val text = paste() ?: return null
        return Pasted(text, clipboard.primaryClipDescription?.label?.toString() == ownLabel)
    }

    /** The clipboard's text, or null when it holds none. */
    fun paste(): String? =
        clipboard.primaryClip
            ?.takeIf { it.itemCount > 0 }
            ?.getItemAt(0)
            ?.text
            ?.toString()
            ?.takeIf { it.isNotBlank() }

    fun clear() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            clipboard.clearPrimaryClip()
        } else {
            clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
        }
    }

    /** Whether the clipboard's current content is marked sensitive. */
    fun holdsSensitive(): Boolean = clipboard.primaryClipDescription?.extras?.getBoolean(sensitiveExtra()) == true

    private fun sensitiveExtra(): String =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ClipDescription.EXTRA_IS_SENSITIVE
        } else {
            // The same key, readable by keyboards and the system before Android 13 named it.
            "android.content.extra.IS_SENSITIVE"
        }
}
