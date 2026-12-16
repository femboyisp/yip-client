package com.femboyisp.yip.data

/**
 * Computes narrow mesh overlay routes for Android's [android.net.VpnService.Builder]
 * without hijacking the entire `fd00::/8` ULA range (femboyisp/yip-client#87,
 * matching femboyisp/yip#428).
 */
object MeshRoutes {
    const val LEGACY_YIP_PREFIX = "fd00:7969:70::"
    const val LEGACY_YIP_PREFIX_LEN = 48

    /**
     * Returns `(address, prefixLength)` pairs to install on the TUN interface:
     * - Always includes the node's own `/128` address.
     * - If the node is in the legacy `fd00:7969:70::/48` yip mesh range, includes
     *   that `/48` instead of blanket `fd00::/8`.
     * - Includes any valid explicit `addr/prefix` entries from [extraCidrs]
     *   (rejecting blanket `fd00::/8`, `::/0`, and `0.0.0.0/0`).
     */
    fun forOverlay(overlayIpv6: String, extraCidrs: List<String> = emptyList()): List<Pair<String, Int>> {
        val cleanIp = overlayIpv6.substringBefore('/').trim()
        val routes = linkedSetOf<Pair<String, Int>>()
        if (cleanIp.isNotEmpty()) {
            routes.add(cleanIp to 128)
            if (cleanIp.lowercase().startsWith("fd00:7969:70:")) {
                routes.add(LEGACY_YIP_PREFIX to LEGACY_YIP_PREFIX_LEN)
            }
        }
        for (raw in extraCidrs) {
            val trimmed = raw.trim()
            val slash = trimmed.indexOf('/')
            if (slash <= 0 || slash == trimmed.length - 1) continue
            val addr = trimmed.substring(0, slash).trim()
            val prefix = trimmed.substring(slash + 1).trim().toIntOrNull() ?: continue
            val isV6 = addr.contains(':')
            val maxPrefix = if (isV6) 128 else 32
            if (prefix !in 1..maxPrefix) continue
            // Never allow blanket fd00::/8 ULA hijack.
            if (isV6 && prefix <= 8 && addr.lowercase().startsWith("fd")) continue
            routes.add(addr to prefix)
        }
        return routes.toList()
    }
}
