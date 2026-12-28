package com.femboyisp.yip.qr

import android.net.Uri
import android.util.Base64
import com.femboyisp.yip.data.Profile
import com.femboyisp.yip.data.RouteMode
import org.json.JSONObject
import java.nio.charset.StandardCharsets

data class ParsedTicket(
    val id: String = "",
    val name: String,
    val networkId: String,
    val routeMode: String = "MeshOnly",
    val endpoint: String = "",
    val overlayIp: String,
    val caPublic: String = "",
    val memberCertHex: String = "",
    val rootsHex: String = "",
    val localPrivateHex: String = "",
    val localPqSeedHex: String = "",
    val memberSignPrivateHex: String = "",
    val obfPskHex: String = "",
    val controlUrl: String = "",
    val controlTicket: String = "",
    val nodeId: String = "",
    val relays: List<String> = emptyList()
) {
    fun toProfile(): Profile {
        return Profile(
            id = id.ifBlank { "prof-${System.currentTimeMillis()}" },
            name = name.ifBlank { "Enrolled Mesh" },
            networkId = networkId,
            overlayIp = overlayIp,
            endpoint = endpoint,
            routeMode = RouteMode.from(routeMode),
            caPublic = caPublic,
            memberCertHex = memberCertHex,
            rootsHex = rootsHex,
            localPrivateHex = localPrivateHex,
            localPqSeedHex = localPqSeedHex,
            memberSignPrivateHex = memberSignPrivateHex,
            obfPskHex = obfPskHex,
            controlUrl = controlUrl,
            controlTicket = controlTicket,
            nodeId = nodeId,
            relays = relays
        )
    }
}

sealed class QrTicketResult {
    data class Success(val ticket: ParsedTicket) : QrTicketResult()
    data class Error(val message: String) : QrTicketResult()
}

class QrParser {
    companion object {
        private var nativeLibraryLoaded = false

        init {
            try {
                System.loadLibrary("yip_core")
                nativeLibraryLoaded = true
            } catch (_: Throwable) {
                nativeLibraryLoaded = false
            }
        }

        private val instance = QrParser()

        fun isNativeAvailable(): Boolean = nativeLibraryLoaded

        fun parseTicket(ticketStr: String): QrTicketResult {
            return validated(instance.parseTicketInternal(ticketStr))
        }

        /**
         * yip-core's network-ID rule, also for the Kotlin fallback parser:
         * a ticket whose network ID has whitespace, look-alike letters or
         * anything else is refused.
         */
        internal fun validated(result: QrTicketResult): QrTicketResult =
            if (result is QrTicketResult.Success && !TicketEnrolment.isValidNetworkId(result.ticket.networkId)) {
                QrTicketResult.Error("Invalid network ID: use 1 to 64 letters, digits, '.', '_' or '-', starting with a letter or digit")
            } else {
                result
            }
    }

    private external fun parseTicket(ticket: String): String

    fun parseTicketInternal(ticketStr: String): QrTicketResult {
        val nativeFn: ((String) -> String)? = if (nativeLibraryLoaded) {
            { parseTicket(it) }
        } else {
            null
        }
        return parseTicketWithNative(ticketStr, nativeFn)
    }

    internal fun parseTicketWithNative(ticketStr: String, nativeParser: ((String) -> String)?): QrTicketResult {
        if (nativeParser != null) {
            try {
                val jsonStr = nativeParser(ticketStr)
                if (jsonStr.isNotBlank()) {
                    val obj = JSONObject(jsonStr)
                    if (obj.has("error")) {
                        val errMsg = obj.optString("error").ifBlank { "Invalid ticket" }
                        return QrTicketResult.Error(errMsg)
                    }

                    val name = optText(obj, "name") ?: "Enrolled Mesh"
                    val net = optText(obj, "network_id", "networkId")
                    val mode = optText(obj, "route_mode", "routeMode") ?: "MeshOnly"
                    val endpoint = optText(obj, "endpoint") ?: ""
                    val overlayIp = optText(obj, "overlay_ipv6", "assigned_ip", "overlayIp", "ip")
                    val id = optText(obj, "id") ?: "prof-${System.currentTimeMillis()}"

                    if (overlayIp.isNullOrBlank()) {
                        return QrTicketResult.Error("Ticket missing required overlay IP assignment")
                    }

                    if (!net.isNullOrBlank()) {
                        return QrTicketResult.Success(
                            parsedTicketFromJson(
                                obj = obj,
                                id = id,
                                name = name,
                                networkId = net,
                                routeMode = mode,
                                endpoint = endpoint,
                                overlayIp = overlayIp
                            )
                        )
                    }
                }
            } catch (_: Throwable) {
                // Fall back to pure Kotlin parser
            }
        }
        return parseTicketFallback(ticketStr)
    }

    internal fun parseTicketFallback(raw: String): QrTicketResult {
        val cleaned = raw.trim()
        if (cleaned.isEmpty()) {
            return QrTicketResult.Error("Ticket payload is empty")
        }

        var jsonStr: String? = null

        if (cleaned.startsWith("yip://", ignoreCase = true)) {
            val queryPart = if (cleaned.contains("?")) cleaned.substringAfter("?") else ""
            var ticketParam: String? = null
            var nameParam: String? = null
            var netParam: String? = null
            var modeParam: String? = null
            var endpointParam: String? = null
            var overlayIpParam: String? = null

            try {
                val uri = Uri.parse(cleaned)
                ticketParam = uri.getQueryParameter("ticket")
                nameParam = uri.getQueryParameter("name")
                netParam = uri.getQueryParameter("net")
                    ?: uri.getQueryParameter("network_id")
                    ?: uri.getQueryParameter("networkid")
                modeParam = uri.getQueryParameter("mode")
                    ?: uri.getQueryParameter("route_mode")
                    ?: uri.getQueryParameter("routemode")
                endpointParam = uri.getQueryParameter("endpoint")
                overlayIpParam = uri.getQueryParameter("ip")
                    ?: uri.getQueryParameter("overlay_ipv6")
                    ?: uri.getQueryParameter("overlay_ip")
                    ?: uri.getQueryParameter("overlayip")
            } catch (_: Throwable) {
                if (queryPart.isNotEmpty()) {
                    for (pair in queryPart.split("&")) {
                        val parts = pair.split("=", limit = 2)
                        if (parts.size == 2) {
                            val key = parts[0].lowercase()
                            val value = java.net.URLDecoder.decode(parts[1], "UTF-8")
                            when (key) {
                                "ticket" -> ticketParam = value
                                "name" -> nameParam = value
                                "net", "network_id", "networkid" -> netParam = value
                                "mode", "route_mode", "routemode" -> modeParam = value
                                "endpoint" -> endpointParam = value
                                "ip", "overlay_ipv6", "overlay_ip", "overlayip" -> overlayIpParam = value
                            }
                        }
                    }
                }
            }

            if (!ticketParam.isNullOrBlank()) {
                jsonStr = decodeBase64Safe(ticketParam)
            }
            if (jsonStr == null && !netParam.isNullOrBlank()) {
                val mode = modeParam ?: "MeshOnly"
                val endpoint = endpointParam ?: ""
                val overlayIp = overlayIpParam?.takeIf { it.isNotBlank() }
                    ?: return QrTicketResult.Error("Ticket missing required overlay IP assignment")

                return QrTicketResult.Success(
                    ParsedTicket(
                        id = "prof-${System.currentTimeMillis()}",
                        name = nameParam?.takeIf { it.isNotBlank() } ?: netParam,
                        networkId = netParam,
                        routeMode = mode,
                        endpoint = endpoint,
                        overlayIp = overlayIp
                    )
                )
            } else if (jsonStr == null && netParam.isNullOrBlank()) {
                return QrTicketResult.Error("Missing network ID in invitation link")
            }
        } else if (cleaned.startsWith("{")) {
            jsonStr = cleaned
        } else {
            jsonStr = decodeBase64Safe(cleaned)
        }

        if (jsonStr.isNullOrBlank()) {
            return QrTicketResult.Error("Unable to decode ticket payload")
        }

        return try {
            val obj = JSONObject(jsonStr)
            val name = optText(obj, "name") ?: "Enrolled Mesh"
            val net = optText(obj, "network_id", "networkId")
                ?: return QrTicketResult.Error("Ticket missing required network ID")
            val mode = optText(obj, "route_mode", "routeMode") ?: "MeshOnly"
            val endpoint = optText(obj, "endpoint") ?: ""
            val overlayIp = optText(obj, "overlay_ipv6", "assigned_ip", "overlayIp", "ip")
                ?: return QrTicketResult.Error("Ticket missing required overlay IP assignment")
            val id = optText(obj, "id") ?: "prof-${System.currentTimeMillis()}"

            QrTicketResult.Success(
                parsedTicketFromJson(
                    obj = obj,
                    id = id,
                    name = name,
                    networkId = net,
                    routeMode = mode,
                    endpoint = endpoint,
                    overlayIp = overlayIp
                )
            )
        } catch (e: Exception) {
            QrTicketResult.Error("Invalid ticket JSON format: ${e.message}")
        }
    }

    private fun decodeBase64Safe(input: String): String? {
        val clean = input.trim()
        try {
            val flags = listOf(
                Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING,
                Base64.URL_SAFE or Base64.NO_WRAP,
                Base64.DEFAULT or Base64.NO_WRAP,
                Base64.DEFAULT
            )
            for (flag in flags) {
                try {
                    val bytes = Base64.decode(clean, flag)
                    if (bytes != null && bytes.isNotEmpty()) {
                        val str = String(bytes, StandardCharsets.UTF_8).trim()
                        if (str.startsWith("{") || str.contains("network_id") || str.contains("name")) {
                            return str
                        }
                    }
                } catch (_: Throwable) {
                }
            }
        } catch (_: Throwable) {
        }

        try {
            val decoders = listOf(
                java.util.Base64.getUrlDecoder(),
                java.util.Base64.getDecoder()
            )
            for (decoder in decoders) {
                try {
                    val bytes = decoder.decode(clean)
                    if (bytes != null && bytes.isNotEmpty()) {
                        val str = String(bytes, StandardCharsets.UTF_8).trim()
                        if (str.startsWith("{") || str.contains("network_id") || str.contains("name")) {
                            return str
                        }
                    }
                } catch (_: Throwable) {
                }
            }
        } catch (_: Throwable) {
        }

        return null
    }

    /**
     * The first of `keys` with text in it, as written. yip-core writes an
     * unset field as JSON null, which Android's optString returns as "null".
     */
    private fun optText(obj: JSONObject, vararg keys: String): String? =
        keys.firstNotNullOfOrNull { key ->
            if (obj.isNull(key)) null else obj.optString(key, "").takeIf { it.isNotBlank() }
        }

    private fun optNonEmpty(obj: JSONObject, vararg keys: String): String {
        for (key in keys) {
            if (!obj.isNull(key)) {
                val value = obj.optString(key, "").trim()
                if (value.isNotEmpty() && value != "null") {
                    return value
                }
            }
        }
        return ""
    }

    private fun parsedTicketFromJson(
        obj: JSONObject,
        id: String,
        name: String,
        networkId: String,
        routeMode: String,
        endpoint: String,
        overlayIp: String
    ): ParsedTicket {
        val relaysList = mutableListOf<String>()
        val relaysArray = obj.optJSONArray("relays")
        if (relaysArray != null) {
            for (i in 0 until relaysArray.length()) {
                val r = relaysArray.optString(i, "").trim()
                if (r.isNotEmpty() && r != "null") {
                    relaysList.add(r)
                }
            }
        }
        return ParsedTicket(
            id = id,
            name = name,
            networkId = networkId,
            routeMode = routeMode,
            endpoint = endpoint,
            overlayIp = overlayIp,
            caPublic = optNonEmpty(obj, "ca_public", "ca_root_pubkey"),
            memberCertHex = optNonEmpty(obj, "cert", "member_cert_hex"),
            rootsHex = optNonEmpty(obj, "roots", "roots_hex"),
            localPrivateHex = optNonEmpty(obj, "local_private", "local_private_hex"),
            localPqSeedHex = optNonEmpty(obj, "local_pq_seed", "local_pq_seed_hex"),
            memberSignPrivateHex = optNonEmpty(obj, "member_sign_private", "member_sign_private_hex"),
            obfPskHex = optNonEmpty(obj, "obf_psk", "obf_psk_hex"),
            controlUrl = optNonEmpty(obj, "control_url", "ctrl", "ctrl_url"),
            controlTicket = optNonEmpty(obj, "control_ticket", "ctrl_ticket"),
            nodeId = optNonEmpty(obj, "node_id", "nodeId"),
            relays = relaysList
        )
    }
}
