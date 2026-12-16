package com.femboyisp.yip.data

import java.net.Inet6Address
import java.net.InetAddress

/**
 * Computes narrow mesh overlay routes for Android's [android.net.VpnService.Builder]
 * without hijacking the entire `fd00::/8` ULA range (femboyisp/yip-client#87,
 * matching femboyisp/yip#428).
 */
object MeshRoutes {
    const val LEGACY_YIP_PREFIX = "fd00:7969:70::"
    const val LEGACY_YIP_PREFIX_LEN = 48

    private val LEGACY_YIP_PREFIX_BYTES = byteArrayOf(
        0xfd.toByte(),
        0x00,
        0x79,
        0x69,
        0x00,
        0x70
    )

    private fun parseNumericIp(raw: String): InetAddress? {
        val s = raw.trim()
        if (s.isEmpty()) return null
        // Reject hostnames so InetAddress.getByName never performs a blocking DNS lookup.
        val isNumericChars = if (s.contains(':')) {
            s.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }
        } else {
            s.all { it in '0'..'9' || it == '.' }
        }
        if (!isNumericChars) return null
        return try {
            InetAddress.getByName(s)
        } catch (_: Exception) {
            null
        }
    }

    private fun isInLegacyYipPrefix(addr: InetAddress): Boolean {
        if (addr !is Inet6Address) return false
        val bytes = addr.address
        if (bytes.size < LEGACY_YIP_PREFIX_BYTES.size) return false
        for (i in LEGACY_YIP_PREFIX_BYTES.indices) {
            if (bytes[i] != LEGACY_YIP_PREFIX_BYTES[i]) return false
        }
        return true
    }

    /**
     * Returns `(address, prefixLength)` pairs to install on the TUN interface:
     * - Always includes the node's own `/128` address.
     * - If the node is in the legacy `fd00:7969:70::/48` yip mesh range (matched by
     *   exact 6-byte prefix so expanded forms like `fd00:7969:0070::42` match),
     *   includes that `/48` instead of blanket `fd00::/8`.
     * - Includes any valid explicit numeric `addr/prefix` entries from [extraCidrs],
     *   rejecting over-broad IPv6 prefixes (`<= 8`, which covers `::/0`, `::/1`,
     *   `fc00::/7`, and `fd00::/8`) and IPv4 `0.0.0.0/0`.
     */
    fun forOverlay(overlayIpv6: String, extraCidrs: List<String> = emptyList()): List<Pair<String, Int>> {
        val cleanIp = overlayIpv6.substringBefore('/').trim()
        val routes = linkedSetOf<Pair<String, Int>>()
        if (cleanIp.isNotEmpty()) {
            routes.add(cleanIp to 128)
            val parsedOverlay = parseNumericIp(cleanIp)
            if (parsedOverlay != null && isInLegacyYipPrefix(parsedOverlay)) {
                routes.add(LEGACY_YIP_PREFIX to LEGACY_YIP_PREFIX_LEN)
            }
        }
        for (raw in extraCidrs) {
            val trimmed = raw.trim()
            val slash = trimmed.indexOf('/')
            if (slash <= 0 || slash == trimmed.length - 1) continue
            val addrStr = trimmed.substring(0, slash).trim()
            val prefix = trimmed.substring(slash + 1).trim().toIntOrNull() ?: continue
            val parsed = parseNumericIp(addrStr) ?: continue
            val isV6 = parsed is Inet6Address
            if (isV6) {
                // Reject blanket IPv6 routes (::/0, ::/1, fc00::/7, fd00::/8).
                if (prefix !in 9..128) continue
            } else {
                if (prefix !in 1..32) continue
            }
            routes.add(addrStr to prefix)
        }
        return routes.toList()
    }
}
