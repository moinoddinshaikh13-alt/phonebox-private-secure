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
        const val PREFIX = "phonebox-secret:v2:"
        private const val LEGACY_PREFIX = "phonebox-secret:v1:"
        private const val TAG = "PhoneBox.SecretPrefs"
    }

    @Synchronized
    fun getString(key: String, defaultValue: String? = null): String? {
        val stored = prefs.getString(key, null) ?: return defaultValue
        if (stored.startsWith(PREFIX)) {
            return try {
                decrypt(stored, key, bindKey = true)
            } catch (error: Exception) {
                Log.e(TAG, "Unable to decrypt preference '$key'; value was preserved", error)
                null
            }
        }
        if (stored.startsWith("phonebox-secret:") && !stored.startsWith(LEGACY_PREFIX)) {
            Log.e(TAG, "Unknown encrypted preference format for '$key'; value was preserved")
            return null
        }
        if (stored.startsWith(LEGACY_PREFIX)) {
            // Development builds that used v1 ciphertext did not bind it to the preference name. Upgrade it in place.
            return try {
                val plain = decrypt(stored, key, bindKey = false)
                val encrypted = encode(key, plain)
                if (!prefs.edit().putString(key, encrypted).commit()) {
                    Log.e(TAG, "Unable to upgrade encrypted preference '$key'")
                    null
                } else plain
            } catch (error: Exception) {
                Log.e(TAG, "Unable to upgrade encrypted preference '$key'; value was preserved", error)
                null
            }
        }

        // Legacy plaintext migration. Commit before returning so a process death cannot leave a partially migrated value.
        return try {
            val encrypted = encode(key, stored)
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
            if (value == null) edit.remove(key) else edit.putString(key, encode(key, value))
            edit.commit()
        } catch (error: Exception) {
            Log.e(TAG, "Unable to persist encrypted preference '$key'", error)
            false
        }
    }

    /** Encode without writing, for callers that must update multiple preferences atomically. */
    @Synchronized
    fun encode(key: String, value: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, keyProvider.getOrCreate())
        cipher.updateAAD(key.toByteArray(Charsets.UTF_8))
        val iv = cipher.iv ?: throw IllegalStateException("Android Keystore did not return a GCM IV")
        val ciphertext = cipher.doFinal(value.toByteArray(Charsets.UTF_8))
        val payload = ByteArray(iv.size + ciphertext.size)
        System.arraycopy(iv, 0, payload, 0, iv.size)
        System.arraycopy(ciphertext, 0, payload, iv.size, ciphertext.size)
        return PREFIX + Base64.encodeToString(payload, Base64.NO_WRAP)
    }

    private fun decrypt(value: String, key: String, bindKey: Boolean): String {
        val prefix = if (bindKey) PREFIX else LEGACY_PREFIX
        val payload = Base64.decode(value.substring(prefix.length), Base64.NO_WRAP)
        if (payload.size <= 12) throw IllegalStateException("Encrypted preference is truncated")
        val iv = payload.copyOfRange(0, 12)
        val ciphertext = payload.copyOfRange(12, payload.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, keyProvider.getOrCreate(), GCMParameterSpec(128, iv))
        if (bindKey) cipher.updateAAD(key.toByteArray(Charsets.UTF_8))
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
        if (store.containsAlias(alias)) {
            // An existing alias may protect encrypted preferences. Never delete/replace it just because Keystore
            // temporarily cannot read it: doing so would permanently strand every value encrypted with that key.
            return try {
                store.getKey(alias, null) as? SecretKey
                    ?: throw IllegalStateException("Existing Android Keystore AES key is unavailable")
            } catch (error: Exception) {
                throw IllegalStateException("Existing Android Keystore AES key cannot be unlocked; stored values were preserved", error)
            }
        }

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
        if (certificate != null || wrapped != null) {
            if (certificate == null || wrapped == null)
                throw IllegalStateException("Existing Android Keystore RSA key and wrapped AES key do not match; stored values were preserved")
            return try {
                val privateKey = store.getKey(rsaAlias, null) as? java.security.PrivateKey
                    ?: throw IllegalStateException("Existing Android Keystore RSA key is unavailable")
                val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
                cipher.init(Cipher.DECRYPT_MODE, privateKey)
                val raw = cipher.doFinal(Base64.decode(wrapped, Base64.NO_WRAP))
                if (raw.size != 32) throw IllegalStateException("Wrapped AES key has an invalid size")
                SecretKeySpec(raw, "AES")
            } catch (error: Exception) {
                Log.e("PhoneBox.SecretPrefs", "Unable to unwrap the existing Android Keystore AES key; stored values were preserved", error)
                throw IllegalStateException("Existing Android Keystore AES key cannot be unlocked; stored values were preserved", error)
            }
        }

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
