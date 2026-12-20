package net.oxog.phonebox.deskpanel

import android.content.Context
import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import javax.crypto.spec.SecretKeySpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class AgentLinkRouteTest {
    private fun pairedContext(): Context {
        val context = RuntimeEnvironment.getApplication()
        val computers = JSONArray()
            .put(AgentLink.Pc("A", "A", emptyList(), 8766, "wifi-token-A").json())
            .put(AgentLink.Pc("B", "B", emptyList(), 8766, "wifi-token-B").json())
        context.getSharedPreferences(AgentLink.PAIRING_PREFS, Context.MODE_PRIVATE).edit()
            .putString("pcs", computers.toString()).putString("active", "A").apply()
        return context
    }

    private fun testSecrets(context: Context): SecretPrefs {
        val prefs = context.getSharedPreferences(AgentLink.PAIRING_PREFS, Context.MODE_PRIVATE)
        val key = SecretKeySpec(ByteArray(32) { (it + 1).toByte() }, "AES")
        return SecretPrefs(prefs, SecretKeyProvider { key })
    }

    @Test
    fun loadingLegacyPairingsEncryptsTheStoredTokenJson() {
        val context = pairedContext()
        AgentLink(context, secretPrefsOverride = testSecrets(context))
        val stored = context.getSharedPreferences(AgentLink.PAIRING_PREFS, Context.MODE_PRIVATE)
            .getString("pcs", null)!!

        assertTrue(stored.startsWith(SecretPrefs.PREFIX))
        assertFalse(stored.contains("wifi-token-A"))
        assertFalse(stored.contains("wifi-token-B"))
    }

    @Test
    fun unreadableEncryptedPairingsAreNotOverwrittenBySelectOrForget() {
        val context = pairedContext()
        val prefs = context.getSharedPreferences(AgentLink.PAIRING_PREFS, Context.MODE_PRIVATE)
        val originalSecrets = testSecrets(context)
        val original = originalSecrets.encode(
            "pcs",
            JSONArray()
                .put(AgentLink.Pc("A", "A", emptyList(), 8766, "wifi-token-A").json())
                .put(AgentLink.Pc("B", "B", emptyList(), 8766, "wifi-token-B").json())
                .toString(),
        )
        assertTrue(prefs.edit().putString("pcs", original).putString("active", "A").commit())

        val wrongKey = SecretKeySpec(ByteArray(32) { (it + 41).toByte() }, "AES")
        val link = AgentLink(context, secretPrefsOverride = SecretPrefs(prefs, SecretKeyProvider { wrongKey }))

        assertFalse(link.select("A"))
        link.forget("A")
        assertEquals(original, prefs.getString("pcs", null))
    }

    @Test
    fun directWifiStandbyIsReevaluatedAfterSwitchingFromUsb() {
        val modes = mutableListOf<String>()
        lateinit var link: AgentLink
        val context = pairedContext()
        link = AgentLink(context, secretPrefsOverride = testSecrets(context)) {
            modes.add(StandbyPolicy.modeForConnection("off", true, link.lastConnectedRoute, true))
        }

        link.recordRoute(AgentLink.Route.USB, "A")
        assertEquals(listOf("off"), modes)

        link.recordRoute(AgentLink.Route.NONE)
        assertEquals(AgentLink.Route.USB, link.lastConnectedRoute)
        link.recordRoute(AgentLink.Route.WIFI, "A")
        assertEquals(listOf("off", StandbyPolicy.WIFI_DATA), modes)

        link.recordRoute(AgentLink.Route.NONE)
        assertEquals(AgentLink.Route.WIFI, link.lastConnectedRoute)
        link.recordRoute(AgentLink.Route.WIFI, "A")
        assertEquals(listOf("off", StandbyPolicy.WIFI_DATA), modes)

        link.recordRoute(AgentLink.Route.USB, "A")
        assertEquals(listOf("off", StandbyPolicy.WIFI_DATA, "off"), modes)
    }

    @Test
    fun selectingAnOfflineComputerIgnoresThePreviousComputersUsbRoute() {
        val modes = mutableListOf<String>()
        lateinit var link: AgentLink
        val context = pairedContext()
        link = AgentLink(context, secretPrefsOverride = testSecrets(context)) {
            modes.add(StandbyPolicy.modeForConnection("off", true, link.lastConnectedRoute, true))
        }

        link.recordRoute(AgentLink.Route.USB, "A")
        link.recordRoute(AgentLink.Route.NONE)
        assertEquals(AgentLink.Route.USB, link.lastConnectedRoute)
        assertTrue(link.select("B"))
        assertEquals(listOf("off", StandbyPolicy.WIFI_DATA), modes)
        assertEquals(AgentLink.Route.NONE, link.lastConnectedRoute)

        link.recordRoute(AgentLink.Route.USB, "A") // A's late response cannot change B's standby.
        assertEquals(AgentLink.Route.NONE, link.lastConnectedRoute)
        link.recordRoute(AgentLink.Route.WIFI, "B")
        link.recordRoute(AgentLink.Route.NONE)
        assertEquals(AgentLink.Route.WIFI, link.lastConnectedRoute)
    }
}
