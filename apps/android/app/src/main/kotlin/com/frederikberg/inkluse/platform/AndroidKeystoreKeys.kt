package com.frederikberg.inkluse.platform

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.frederikberg.inkluse.kit.setup.SecretItem
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * The AES keys that seal the stored secrets. They are generated inside the AndroidKeyStore and never
 * leave it, so a sealed file is useless off this device or to another app.
 *
 * Two keys: the interim archive key is sealed under one usable only while the phone is unlocked; every
 * other item under one usable on a locked phone too, because the nightly run reads the read key, the
 * device key and Signal's backup key while the phone sleeps.
 */
object AndroidKeystoreKeys {
    private const val PROVIDER = "AndroidKeyStore"

    fun forItem(
        item: SecretItem,
        prefix: String,
    ): SecretKey =
        if (item == SecretItem.ARCHIVE_KEY_INTERIM) {
            key("$prefix.interim", unlockedOnly = true)
        } else {
            key("$prefix.secrets", unlockedOnly = false)
        }

    @Synchronized
    private fun key(
        alias: String,
        unlockedOnly: Boolean,
    ): SecretKey {
        val keyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }
        (keyStore.getKey(alias, null) as? SecretKey)?.let { return it }
        val spec =
            KeyGenParameterSpec
                .Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(false)
                .apply {
                    if (unlockedOnly &&
                        Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                    ) {
                        setUnlockedDeviceRequired(true)
                    }
                }.build()
        return KeyGenerator
            .getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
            .apply { init(spec) }
            .generateKey()
    }
}
