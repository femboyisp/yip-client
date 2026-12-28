package com.femboyisp.yip.security

import com.femboyisp.yip.data.Profile
import com.femboyisp.yip.data.RouteMode
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class KeyBackupJsonTest {
    private val profile = Profile(
        id = "prof-1",
        name = "phone",
        networkId = "00112233445566778899aabbccddeeff",
        overlayIp = "fd00:7969:70::5",
        endpoint = "198.51.100.1:51820",
        routeMode = RouteMode.SPLIT_TUNNEL,
        caPublic = "aa",
        memberCertHex = "bb",
        rootsHex = "cc",
        localPrivateHex = "11".repeat(32),
        localPqSeedHex = "44".repeat(64),
        memberSignPrivateHex = "22".repeat(32),
        obfPskHex = "33".repeat(32),
        controlUrl = "https://ctl.example",
        controlTicket = "tkt",
        nodeId = "node-7",
        relays = listOf("r1:1", "r2:2")
    )

    @Test
    fun mapsEveryFieldBothWays() {
        val native = KeyBackupJson.toNative(profile)
        assertEquals("SplitTunnel", native.getString("route_mode"))
        // The directory node ID is not yip-ctrl's node ID.
        assertFalse(native.has("control_node_id"))
        assertEquals("node-7", native.getString("directory_node_id"))
        assertEquals("11".repeat(32), native.getString("local_private"))
        assertEquals("44".repeat(64), native.getString("local_pq_seed"))
        // Through a string, as it crosses the JNI boundary.
        val back = KeyBackupJson.fromNative(JSONObject(native.toString()))
        assertEquals(profile, back)
    }

    @Test
    fun blankFieldsAreLeftOutAndNullsReadAsBlank() {
        val bare = Profile("p", "n", "net", "")
        val native = KeyBackupJson.toNative(bare)
        assertFalse(native.has("overlay_ip"))
        assertFalse(native.has("local_private"))
        assertFalse(native.has("local_pq_seed"))
        native.put("endpoint", JSONObject.NULL)
        assertEquals(bare, KeyBackupJson.fromNative(native))
    }

    @Test
    fun unknownRouteModeIsRefused() {
        val native = KeyBackupJson.toNative(profile).put("route_mode", "Teleport")
        assertThrows(KeyBackupException::class.java) { KeyBackupJson.fromNative(native) }
    }

    @Test
    fun repliesUnwrapOrThrowTheRustError() {
        assertEquals(1, KeyBackupJson.unwrap("""{"ok":true,"value":1}"""))
        val e = assertThrows(KeyBackupException::class.java) {
            KeyBackupJson.unwrap("""{"ok":false,"error":"The quiz answers do not match"}""")
        }
        assertEquals("The quiz answers do not match", e.message)
        assertThrows(KeyBackupException::class.java) { KeyBackupJson.unwrap(null) }
        assertNull(KeyBackupJson.unwrap("""{"ok":true,"value":null}""").takeIf { it != JSONObject.NULL })
    }
}
