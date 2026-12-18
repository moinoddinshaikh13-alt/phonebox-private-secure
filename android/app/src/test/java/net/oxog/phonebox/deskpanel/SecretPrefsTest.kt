package net.oxog.phonebox.deskpanel

import android.content.Context
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import javax.crypto.spec.SecretKeySpec
import java.util.UUID

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class SecretPrefsTest {
    private fun prefs() = RuntimeEnvironment.getApplication()
        .getSharedPreferences("secret-prefs-test-${UUID.randomUUID()}", Context.MODE_PRIVATE)

    private fun secrets(prefs: android.content.SharedPreferences): SecretPrefs {
        val key = SecretKeySpec(ByteArray(32) { (it + 1).toByte() }, "AES")
        return SecretPrefs(prefs, SecretKeyProvider { key })
    }

    @Test
    fun legacyPlaintextIsMigratedBeforeItIsReturned() {
        val backing = prefs()
        val secret = "phonebox-test-token-should-not-remain-in-preferences"
        backing.edit().putString("token", secret).commit()

        val encrypted = secrets(backing)
        assertEquals(secret, encrypted.getString("token"))
        val stored = backing.getString("token", null)!!

        assertTrue(stored.startsWith(SecretPrefs.PREFIX))
        assertFalse(stored.contains(secret))
        assertEquals(secret, secrets(backing).getString("token"))
    }

    @Test
    fun valuesUseFreshGcmNoncesAndCanBeReadByANewInstance() {
        val backing = prefs()
        val encrypted = secrets(backing)
        val first = encrypted.encode("token", "same secret")
        val second = encrypted.encode("same secret")

        assertNotEquals(first, second)
        assertTrue(encrypted.putString("token", "same secret"))
        assertEquals("same secret", secrets(backing).getString("token"))
    }

    @Test
    fun ciphertextCannotBeMovedBetweenPreferenceNames() {
        val backing = prefs()
        val encrypted = secrets(backing)
        assertTrue(encrypted.putString("token", "token secret"))
        assertTrue(encrypted.putString("key", "usb secret"))
        val token = backing.getString("token", null)
        val key = backing.getString("key", null)
        assertTrue(backing.edit().putString("token", key).putString("key", token).commit())

        assertNull(encrypted.getString("token"))
        assertEquals(key, backing.getString("token", null))
    }

    @Test
    fun v1CiphertextIsUpgradedToPreferenceBoundV2() {
        val backing = prefs()
        val key = SecretKeySpec(ByteArray(32) { (it + 1).toByte() }, "AES")
        val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val ciphertext = cipher.doFinal("legacy encrypted value".toByteArray(Charsets.UTF_8))
        val payload = ByteArray(iv.size + ciphertext.size)
        System.arraycopy(iv, 0, payload, 0, iv.size)
        System.arraycopy(ciphertext, 0, payload, iv.size, ciphertext.size)
        val legacy = "phonebox-secret:v1:" + android.util.Base64.encodeToString(payload, android.util.Base64.NO_WRAP)
        assertTrue(backing.edit().putString("token", legacy).commit())

        assertEquals("legacy encrypted value", secrets(backing).getString("token"))
        assertTrue(backing.getString("token", null)!!.startsWith(SecretPrefs.PREFIX))
    }

    @Test
    fun authenticationFailureNeverFallsBackToCiphertextAsPlaintext() {
        val backing = prefs()
        val encrypted = secrets(backing)
        assertTrue(encrypted.putString("token", "important secret"))
        val original = backing.getString("token", null)!!
        val damaged = original.dropLast(2) + "AA"
        backing.edit().putString("token", damaged).commit()

        assertNull(encrypted.getString("token"))
        assertEquals(damaged, backing.getString("token", null))
    }

    @Test
    fun unavailableKeystoreNeverReplacesExistingCiphertext() {
        val backing = prefs()
        val original = secrets(backing)
        assertTrue(original.putString("pcs", """[{"id":"paired-pc","token":"important"}]"""))
        val stored = backing.getString("pcs", null)

        val unavailable = SecretPrefs(backing, SecretKeyProvider {
            throw IllegalStateException("Keystore is temporarily unavailable")
        })

        assertNull(unavailable.getString("pcs", null))
        assertFalse(unavailable.putString("pcs", "[]"))
        assertEquals(stored, backing.getString("pcs", null))
    }

    @Test
    fun androidKeystoreProviderCanRoundTripASecret() {
        val context = RuntimeEnvironment.getApplication()
        val backing = context.getSharedPreferences("android-keystore-secret-test-${UUID.randomUUID()}", Context.MODE_PRIVATE)
        val provider = AndroidKeyStoreSecretKeyProvider(context, backing, "test-${UUID.randomUUID()}")
        val encrypted = SecretPrefs(backing, provider)

        assertTrue(encrypted.putString("token", "keystore-protected"))
        assertEquals("keystore-protected", encrypted.getString("token"))
        assertTrue(backing.getString("token", null)!!.startsWith(SecretPrefs.PREFIX))
    }

    @Test
    fun unreadableExistingUsbKeyIsPreservedInsteadOfSilentlyRotated() {
        val backing = prefs()
        val originalKey = SecretKeySpec(ByteArray(32) { (it + 1).toByte() }, "AES")
        val wrongKey = SecretKeySpec(ByteArray(32) { (it + 41).toByte() }, "AES")
        val originalSecrets = SecretPrefs(backing, SecretKeyProvider { originalKey })
        assertTrue(originalSecrets.putString("key", "original-usb-pairing-token-which-is-long-enough"))
        val storedCiphertext = backing.getString("key", null)

        val unreadableSecrets = SecretPrefs(backing, SecretKeyProvider { wrongKey })
        val failure = runCatching { UsbKey.loadOrCreate(backing, unreadableSecrets) }.exceptionOrNull()

        assertTrue(failure is IllegalStateException)
        assertEquals(storedCiphertext, backing.getString("key", null))
    }

    @Test
    fun missingUsbKeyIsCreatedAndPersistedEncrypted() {
        val backing = prefs()
        val encrypted = secrets(backing)

        val made = UsbKey.loadOrCreate(backing, encrypted)

        assertTrue(made.length >= 32)
        assertTrue(backing.getString("key", null)!!.startsWith(SecretPrefs.PREFIX))
        assertEquals(made, encrypted.getString("key", null))
    }

    @Test
    fun nullRemovesTheStoredSecret() {
        val backing = prefs()
        val encrypted = secrets(backing)
        assertTrue(encrypted.putString("token", "secret"))
        assertTrue(encrypted.putString("token", null))
        assertNull(backing.getString("token", null))
        assertNull(encrypted.getString("token"))
    }
}
