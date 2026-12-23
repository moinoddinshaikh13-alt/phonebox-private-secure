package net.oxog.phonebox.deskpanel

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * PB-07: Encrypts sensitive pairing tokens and USB keys stored in SharedPreferences using a
 * non-exportable AES-256-GCM key held in Android Keystore (API 23+, fully supported on Android 9).
 *
 * Stored values are prefixed with "ks1:" + Base64(12-byte IV || ciphertext+tag).
 * Legacy plaintext values are returned as-is by [unprotect] so existing pairings migrate cleanly
 * on the next save.
 */
internal object KeystoreBox {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "phonebox_pairing_secrets_v1"
    private const val PREFIX = "ks1:"
    private const val IV_LEN = 12
    private const val TAG_BITS = 128

    fun isProtected(value: String?): Boolean = value != null && value.startsWith(PREFIX)

    fun protect(plaintext: String): String {
        if (plaintext.isEmpty() || isProtected(plaintext)) return plaintext
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return plaintext
        return runCatching {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
            val iv = cipher.iv
            val ct = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
            val combined = ByteArray(iv.size + ct.size)
            System.arraycopy(iv, 0, combined, 0, iv.size)
            System.arraycopy(ct, 0, combined, iv.size, ct.size)
            PREFIX + Base64.encodeToString(combined, Base64.NO_WRAP)
        }.getOrDefault(plaintext)
    }

    fun unprotect(stored: String): String {
        if (!isProtected(stored)) return stored
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return ""
        return runCatching {
            val combined = Base64.decode(stored.substring(PREFIX.length), Base64.NO_WRAP)
            if (combined.size <= IV_LEN) return ""
            val iv = combined.copyOfRange(0, IV_LEN)
            val ct = combined.copyOfRange(IV_LEN, combined.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(TAG_BITS, iv))
            String(cipher.doFinal(ct), Charsets.UTF_8)
        }.getOrDefault("")
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        gen.init(spec)
        return gen.generateKey()
    }
}
