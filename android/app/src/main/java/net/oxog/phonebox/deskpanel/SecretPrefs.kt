package net.oxog.phonebox.deskpanel

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.security.KeyPairGeneratorSpec
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.Certificate
import java.util.Calendar
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.security.auth.x500.X500Principal

internal fun interface SecretKeyProvider {
    fun getOrCreate(): SecretKey
}

/**
 * Encrypts sensitive SharedPreferences values with AES-GCM. The AES key is non-exportable in Android Keystore on API 23+.
 * Android 5.0/5.1 (the app's minimum API) instead wrap a random AES key with an RSA key pair held by Android Keystore.
 *
 * Values written by older versions are migrated on first read. A failed decrypt never falls back to treating ciphertext
 * as plaintext; the old value is left untouched so a later retry or re-pair can recover safely.
 */
internal class SecretPrefs(
    private val prefs: SharedPreferences,
    private val keyProvider: SecretKeyProvider,
) {
    companion object {
        const val PREFIX = "phonebox-secret:v1:"
        private const val TAG = "PhoneBox.SecretPrefs"
    }

    @Synchronized
    fun getString(key: String, defaultValue: String? = null): String? {
        val stored = prefs.getString(key, null) ?: return defaultValue
        if (stored.startsWith(PREFIX)) {
            return try {
                decrypt(stored)
            } catch (error: Exception) {
                Log.e(TAG, "Unable to decrypt preference '$key'; value was preserved", error)
                null
            }
        }

        // Legacy plaintext migration. Commit before returning so a process death cannot leave a partially migrated value.
        return try {
            val encrypted = encode(stored)
            if (!prefs.edit().putString(key, encrypted).commit()) {
                Log.e(TAG, "Unable to persist encrypted preference '$key'")
                null
            } else stored
        } catch (error: Exception) {
            Log.e(TAG, "Unable to migrate preference '$key'; value was preserved", error)
            null
        }
    }

    @Synchronized
    fun putString(key: String, value: String?): Boolean {
        return try {
            val edit = prefs.edit()
            if (value == null) edit.remove(key) else edit.putString(key, encode(value))
            edit.commit()
        } catch (error: Exception) {
            Log.e(TAG, "Unable to persist encrypted preference '$key'", error)
            false
        }
    }

    /** Encode without writing, for callers that must update multiple preferences atomically. */
    @Synchronized
    fun encode(value: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, keyProvider.getOrCreate())
        val iv = cipher.iv ?: throw IllegalStateException("Android Keystore did not return a GCM IV")
        val ciphertext = cipher.doFinal(value.toByteArray(Charsets.UTF_8))
        val payload = ByteArray(iv.size + ciphertext.size)
        System.arraycopy(iv, 0, payload, 0, iv.size)
        System.arraycopy(ciphertext, 0, payload, iv.size, ciphertext.size)
        return PREFIX + Base64.encodeToString(payload, Base64.NO_WRAP)
    }

    private fun decrypt(value: String): String {
        val payload = Base64.decode(value.substring(PREFIX.length), Base64.NO_WRAP)
        if (payload.size <= 12) throw IllegalStateException("Encrypted preference is truncated")
        val iv = payload.copyOfRange(0, 12)
        val ciphertext = payload.copyOfRange(12, payload.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, keyProvider.getOrCreate(), GCMParameterSpec(128, iv))
        return String(cipher.doFinal(ciphertext), Charsets.UTF_8)
    }
}

/** Platform key provider; no encryption key is stored in plaintext preferences. */
internal class AndroidKeyStoreSecretKeyProvider(
    context: Context,
    private val prefs: SharedPreferences,
    name: String,
) : SecretKeyProvider {
    private val appContext = context.applicationContext
    private val alias = "net.oxog.phonebox.secret.$name.v1"
    private val wrappedKeyPreference = "__phonebox_wrapped_aes_v1"

    @Synchronized
    override fun getOrCreate(): SecretKey {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) getOrCreateAesKey()
        else getOrCreateWrappedAesKey()
    }

    @androidx.annotation.RequiresApi(Build.VERSION_CODES.M)
    private fun getOrCreateAesKey(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        runCatching { store.getKey(alias, null) as? SecretKey }.getOrNull()?.let { return it }
        if (store.containsAlias(alias)) store.deleteEntry(alias)

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build(),
        )
        return generator.generateKey()
    }

    @Suppress("DEPRECATION")
    private fun getOrCreateWrappedAesKey(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val rsaAlias = "$alias.rsa"
        val certificate: Certificate? = store.getCertificate(rsaAlias)
        val wrapped = prefs.getString(wrappedKeyPreference, null)
        if (certificate != null && wrapped != null) {
            try {
                val privateKey = store.getKey(rsaAlias, null) as? java.security.PrivateKey
                    ?: throw IllegalStateException("Android Keystore RSA key is unavailable")
                val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
                cipher.init(Cipher.DECRYPT_MODE, privateKey)
                val raw = cipher.doFinal(Base64.decode(wrapped, Base64.NO_WRAP))
                if (raw.size != 32) throw IllegalStateException("Wrapped AES key has an invalid size")
                return SecretKeySpec(raw, "AES")
            } catch (error: Exception) {
                Log.e("PhoneBox.SecretPrefs", "Unable to unwrap the legacy-device AES key; stored secrets will need re-pairing", error)
            }
        }

        if (store.containsAlias(rsaAlias)) store.deleteEntry(rsaAlias)
        prefs.edit().remove(wrappedKeyPreference).commit()
        val start = Calendar.getInstance()
        val end = Calendar.getInstance().apply { add(Calendar.YEAR, 30) }
        val generator = KeyPairGenerator.getInstance("RSA", "AndroidKeyStore")
        generator.initialize(
            KeyPairGeneratorSpec.Builder(appContext)
                .setAlias(rsaAlias)
                .setSubject(X500Principal("CN=PhoneBox preference encryption"))
                .setSerialNumber(BigInteger.ONE)
                .setStartDate(start.time)
                .setEndDate(end.time)
                .build(),
        )
        val pair = generator.generateKeyPair()
        val raw = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
        cipher.init(Cipher.ENCRYPT_MODE, pair.public)
        val encrypted = Base64.encodeToString(cipher.doFinal(raw), Base64.NO_WRAP)
        if (!prefs.edit().putString(wrappedKeyPreference, encrypted).commit()) {
            throw IllegalStateException("Unable to persist wrapped Android Keystore key")
        }
        return SecretKeySpec(raw, "AES")
    }
}
