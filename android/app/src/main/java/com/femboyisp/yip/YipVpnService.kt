package com.femboyisp.yip

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import org.json.JSONObject
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

class YipVpnService : VpnService() {

    companion object {
        init {
            try {
                System.loadLibrary("yip_app")
            } catch (_: UnsatisfiedLinkError) {
                try {
                    System.loadLibrary("yip_core")
                } catch (e: UnsatisfiedLinkError) {
                    Log.w(TAG, "Native library not available: ${e.message}")
                }
            }
        }

        private const val TAG = "YipVpnService"
        const val ACTION_CONNECT = "com.femboyisp.yip.CONNECT"
        const val ACTION_DISCONNECT = "com.femboyisp.yip.DISCONNECT"
        const val EXTRA_CONFIG_JSON = "com.femboyisp.yip.EXTRA_CONFIG_JSON"
        const val NOTIFICATION_CHANNEL_ID = "yip_vpn_channel"
        const val NOTIFICATION_CHANNEL_NAME = "YIP Service"
        const val NOTIFICATION_ID = 1001
    }

    private external fun startTunnel(tunFd: Int, configJson: String, socketProtector: Any): Long
    private external fun stopTunnel(handle: Long)
    private external fun getStatsJson(handle: Long): String
    private external fun lookupPeers(handle: Long, peerIdsJson: String): Int
    private external fun buildSignedPeerRegisterBody(
        networkId: String,
        nodeId: String,
        overlayIpv6: String,
        cert: String,
        timestampMs: Long,
        memberSignPrivate: String
    ): String
    private external fun signPeerListQuery(
        networkId: String,
        timestampMs: Long,
        memberSignPrivate: String
    ): String

    private var vpnInterface: ParcelFileDescriptor? = null
    private var tunnelHandle: Long = 0L
    private var telemetryExecutor: ScheduledExecutorService? = null
    private var lastRxBytes: Long = 0L
    private var lastTxBytes: Long = 0L
    private var lastTimestampMs: Long = 0L
    private var lastPeerDirectorySyncMs: Long = 0L
    private var activeNetworkId: String = ""
    private var activeOverlayIpv6: String = ""
    private var activeCertHex: String = ""
    private var activeMemberSignPrivateHex: String = ""

    fun protectSocket(socketFd: Int): Boolean = protect(socketFd)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent != null) {
            when (intent.action) {
                ACTION_DISCONNECT -> {
                    Log.i(TAG, "Handling ACTION_DISCONNECT request")
                    disconnect()
                    return START_NOT_STICKY
                }
                ACTION_CONNECT -> {
                    val configJson = intent.getStringExtra(EXTRA_CONFIG_JSON)
                    if (configJson.isNullOrBlank()) {
                        Log.e(TAG, "Config JSON missing from intent, aborting cleanly")
                        abortWithError("Configuration missing")
                        return START_NOT_STICKY
                    }
                    Log.i(TAG, "Handling ACTION_CONNECT request")
                    connect(configJson)
                    return START_STICKY
                }
            }
        }
        return START_NOT_STICKY
    }

    @Synchronized
    private fun teardownTunnel() {
        stopTelemetryUpdates()

        if (tunnelHandle != 0L) {
            val handle = tunnelHandle
            tunnelHandle = 0L
            Log.i(TAG, "Stopping native tunnel handle $handle")
            try {
                stopTunnel(handle)
            } catch (e: Throwable) {
                Log.e(TAG, "Error stopping native tunnel: ${e.message}", e)
            }
        }

        try {
            vpnInterface?.close()
        } catch (e: Throwable) {
            Log.w(TAG, "Error closing VPN interface: ${e.message}", e)
        }
        vpnInterface = null
        activeNetworkId = ""
        activeOverlayIpv6 = ""
        activeCertHex = ""
        activeMemberSignPrivateHex = ""
        com.femboyisp.yip.data.VpnRepository.current.onTunnelDisconnected()
    }

    private fun abortWithError(message: String) {
        Log.e(TAG, "Aborting VPN service: $message")
        createNotificationChannel()
        val notif = buildNotification("Connection Failed", message)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(
                    NOTIFICATION_ID,
                    notif,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                )
            } else {
                startForeground(NOTIFICATION_ID, notif)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
        } catch (t: Throwable) {
            Log.w(TAG, "Failed starting/stopping foreground on abort: ${t.message}")
        }
        com.femboyisp.yip.data.VpnRepository.current.onTunnelDisconnected()
        stopSelf()
    }

    @Synchronized
    private fun connect(configJson: String) {
        teardownTunnel()

        if (configJson.isBlank()) {
            abortWithError("Config JSON is blank")
            return
        }

        val parsedConfig = try {
            JSONObject(configJson)
        } catch (e: Exception) {
            abortWithError("Failed to parse config JSON: ${e.message}")
            return
        }

        val overlayIpv6 = parsedConfig.optString("overlay_ipv6").takeIf { it.isNotBlank() }
        if (overlayIpv6 == null) {
            abortWithError("overlay_ipv6 is missing from config")
            return
        }

        val networkId = parsedConfig.optString("network_id").takeIf { it.isNotBlank() }
        if (networkId == null) {
            abortWithError("network_id is missing from config")
            return
        }
        activeNetworkId = networkId
        activeOverlayIpv6 = overlayIpv6
        activeCertHex = parsedConfig.optString("cert", "").takeIf { it != "null" }?.trim().orEmpty()
        activeMemberSignPrivateHex = parsedConfig.optString("member_sign_private", "").takeIf { it != "null" }?.trim().orEmpty()

        val routeMode = parsedConfig.optString("route_mode", "mesh").lowercase(Locale.ROOT)
        val mtu = parsedConfig.optInt("mtu", 1380)

        val builder = Builder()
            .setSession("yip")
            .setMtu(if (mtu > 0) mtu else 1380)

        try {
            builder.addAddress(overlayIpv6, 128)
        } catch (e: Exception) {
            abortWithError("Failed to add overlay IPv6 address $overlayIpv6: ${e.message}")
            return
        }

        val dnsServers = mutableListOf<String>()
        val dnsArray = parsedConfig.optJSONArray("dns_servers")
        if (dnsArray != null) {
            for (i in 0 until dnsArray.length()) {
                val s = dnsArray.optString(i).trim()
                if (s.isNotEmpty()) dnsServers.add(s)
            }
        }
        if (dnsServers.isEmpty()) {
            dnsServers.add("1.1.1.1")
            dnsServers.add("8.8.8.8")
        }

        val extraRoutes = mutableListOf<String>()
        val routesArray = parsedConfig.optJSONArray("routes_v6")
        if (routesArray != null) {
            for (i in 0 until routesArray.length()) {
                val r = routesArray.optString(i).trim()
                if (r.isNotEmpty()) extraRoutes.add(r)
            }
        }
        val meshRoutes = com.femboyisp.yip.data.MeshRoutes.forOverlay(overlayIpv6, extraRoutes)

        when (routeMode) {
            "exitnode", "exit", "vpn", "fullexitnode", "full", "exit_node", "exit-node" -> {
                // No exit gateway exists yet (femboyisp/yip#298): routing 0/0 and ::/0
                // into the tunnel would blackhole all traffic. Connect mesh-only.
                Log.w(TAG, "Full Tunnel requested but no exit gateway exists; using MeshOnly routing")
                parsedConfig.put("route_mode", "MeshOnly")
                builder.allowBypass()
            }
            "splittunnel", "split" -> {
                Log.i(TAG, "Configuring SplitTunnel routing")
                builder.allowBypass()
            }
            else -> {
                Log.i(TAG, "Configuring MeshOnly routing")
                builder.allowBypass()
            }
        }
        for ((addr, prefix) in meshRoutes) {
            try {
                builder.addRoute(addr, prefix)
            } catch (e: Exception) {
                Log.w(TAG, "Ignoring invalid mesh route '$addr/$prefix': ${e.message}")
            }
        }

        for (dns in dnsServers) {
            try {
                builder.addDnsServer(dns)
            } catch (e: Exception) {
                Log.w(TAG, "Ignoring invalid DNS server '$dns': ${e.message}")
            }
        }

        try {
            builder.addDisallowedApplication(packageName)
        } catch (e: PackageManager.NameNotFoundException) {
            Log.w(TAG, "Failed to exclude self package $packageName: ${e.message}")
        }

        val excludedApps = parsedConfig.optJSONArray("excluded_apps")
        if (excludedApps != null) {
            for (i in 0 until excludedApps.length()) {
                val appPkg = excludedApps.optString(i)
                if (!appPkg.isNullOrBlank()) {
                    try {
                        builder.addDisallowedApplication(appPkg)
                        Log.d(TAG, "Excluded application package: $appPkg")
                    } catch (e: PackageManager.NameNotFoundException) {
                        Log.w(TAG, "Application package not found for split tunneling: $appPkg", e)
                    }
                }
            }
        }

        val pfd = try {
            builder.establish()
        } catch (e: Exception) {
            Log.e(TAG, "Failed to establish VPN interface: ${e.message}", e)
            stopSelf()
            return
        }

        if (pfd == null) {
            abortWithError("VpnService.Builder.establish() returned null")
            return
        }

        vpnInterface = pfd
        val rawFd = pfd.detachFd()

        val handle = try {
            startTunnel(rawFd, parsedConfig.toString(), this)
        } catch (e: Exception) {
            Log.e(TAG, "Native startTunnel threw exception: ${e.message}", e)
            0L
        }

        if (handle == 0L) {
            Log.e(TAG, "startTunnel returned null handle (0), closing detached fd $rawFd")
            try {
                android.os.ParcelFileDescriptor.adoptFd(rawFd).close()
            } catch (t: Throwable) {
                Log.w(TAG, "Failed closing adopted fd $rawFd: ${t.message}")
            }
            vpnInterface = null
            abortWithError("startTunnel returned null handle (0)")
            return
        }

        tunnelHandle = handle
        Log.i(TAG, "YIP mobile tunnel started successfully with handle $handle")

        com.femboyisp.yip.data.VpnRepository.current.onTunnelConnected(overlayIpv6, networkId)

        createNotificationChannel()
        val initialNotification = buildNotification("Throughput: 0 B/s", "Mesh tunnel active")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                initialNotification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, initialNotification)
        }

        startTelemetryUpdates()
    }

    @Synchronized
    private fun disconnect() {
        teardownTunnel()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
        stopSelf()
    }

    override fun onDestroy() {
        Log.i(TAG, "YipVpnService onDestroy")
        disconnect()
        super.onDestroy()
    }

    override fun onRevoke() {
        Log.w(TAG, "VPN permissions revoked by system")
        disconnect()
        super.onRevoke()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                NOTIFICATION_CHANNEL_ID,
                NOTIFICATION_CHANNEL_NAME,
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Active YIP post-quantum mesh tunnel telemetry"
                setShowBadge(false)
            }
            val manager = getSystemService(NotificationManager::class.java)
            manager?.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(throughputText: String, pqcStatusText: String): Notification {
        val disconnectIntent = Intent(this, YipVpnService::class.java).apply {
            action = ACTION_DISCONNECT
        }
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val disconnectPendingIntent = PendingIntent.getService(this, 0, disconnectIntent, flags)

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, NOTIFICATION_CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        builder.setContentTitle("YIP Active")
            .setContentText("$throughputText | $pqcStatusText")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.KITKAT_WATCH) {
            val action = Notification.Action.Builder(
                null,
                "DISCONNECT",
                disconnectPendingIntent
            ).build()
            builder.addAction(action)
        } else {
            @Suppress("DEPRECATION")
            builder.addAction(0, "DISCONNECT", disconnectPendingIntent)
        }

        return builder.build()
    }

    private fun startTelemetryUpdates() {
        stopTelemetryUpdates()
        lastRxBytes = 0L
        lastTxBytes = 0L
        lastTimestampMs = System.currentTimeMillis()

        telemetryExecutor = Executors.newSingleThreadScheduledExecutor().apply {
            scheduleWithFixedDelay({
                updateNotificationTelemetry()
            }, 1, 1, TimeUnit.SECONDS)
        }
    }

    private fun stopTelemetryUpdates() {
        telemetryExecutor?.shutdownNow()
        telemetryExecutor = null
    }

    private fun updateNotificationTelemetry() {
        val handle = tunnelHandle
        if (handle == 0L) return

        val statsJson = try {
            getStatsJson(handle)
        } catch (e: Exception) {
            Log.w(TAG, "Failed to query stats from native engine: ${e.message}")
            return
        }

        if (statsJson.isBlank()) return

        val statsObj = try {
            JSONObject(statsJson)
        } catch (_: Exception) {
            return
        }

        val currentRxBytes = statsObj.optLong("rx_bytes", 0L)
        val currentTxBytes = statsObj.optLong("tx_bytes", 0L)
        val now = System.currentTimeMillis()
        val timeDeltaSec = ((now - lastTimestampMs) / 1000.0).coerceAtLeast(0.1)

        val rxRate = if (lastTimestampMs > 0 && currentRxBytes >= lastRxBytes) {
            ((currentRxBytes - lastRxBytes) / timeDeltaSec).toLong()
        } else {
            0L
        }
        val txRate = if (lastTimestampMs > 0 && currentTxBytes >= lastTxBytes) {
            ((currentTxBytes - lastTxBytes) / timeDeltaSec).toLong()
        } else {
            0L
        }

        lastRxBytes = currentRxBytes
        lastTxBytes = currentTxBytes
        lastTimestampMs = now

        val throughputText = "Rx: ${formatRate(rxRate)} | Tx: ${formatRate(txRate)}"
        val peerCount = statsObj.optJSONArray("peers")?.length() ?: 0
        val pqcStatusText = "Mesh peers: $peerCount"

        val updatedNotification = buildNotification(throughputText, pqcStatusText)
        val notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
        notificationManager?.notify(NOTIFICATION_ID, updatedNotification)

        val rxMbps = (rxRate * 8.0) / 1_000_000.0
        val txMbps = (txRate * 8.0) / 1_000_000.0
        val rxPackets = statsObj.optLong("rx_packets", 0L)
        val replayDrops = statsObj.optLong("replay_drops", 0L)
        val peersArray = statsObj.optJSONArray("peers")
        val peersList = mutableListOf<com.femboyisp.yip.data.PeerInfo>()
        if (peersArray != null) {
            for (i in 0 until peersArray.length()) {
                val p = peersArray.optJSONObject(i) ?: continue
                peersList.add(
                    com.femboyisp.yip.data.PeerInfo(
                        id = p.optString("id"),
                        endpoint = p.optString("endpoint"),
                        rttMs = p.optDouble("rtt_ms", 0.0),
                        handshakeSecsAgo = p.optLong("handshake_secs_ago", 0L),
                        pqKyberState = p.optString("pq_kyber_state", "unknown"),
                        alias = p.optString("alias")
                    )
                )
            }
        }
        val liveRttMs = com.femboyisp.yip.data.VpnRepository.current.computeAveragePeerRttMs(peersList)
        val localNodeId = statsObj.optString("local_node_id", "")
        if (localNodeId.isNotBlank() && activeNetworkId.isNotBlank() && now - lastPeerDirectorySyncMs >= 8000L) {
            lastPeerDirectorySyncMs = now
            syncPeerDirectory(handle, activeNetworkId, localNodeId, activeOverlayIpv6)
        }

        com.femboyisp.yip.data.VpnRepository.current.updateTelemetryFromStats(
            downMbps = kotlin.math.round(rxMbps * 10.0) / 10.0,
            upMbps = kotlin.math.round(txMbps * 10.0) / 10.0,
            rttMs = liveRttMs,
            rxPackets = rxPackets,
            replayDrops = replayDrops,
            peersList = peersList
        )
    }

    private fun syncPeerDirectory(
        handle: Long,
        networkId: String,
        localNodeId: String,
        overlayIpv6: String
    ) {
        val certHex = activeCertHex
        val memberSignPrivateHex = activeMemberSignPrivateHex
        if (certHex.isBlank() || memberSignPrivateHex.isBlank()) {
            Log.d(TAG, "Peer directory sync skipped: missing v2 ticket cert or signing key")
            return
        }

        try {
            val timestampMs = System.currentTimeMillis()
            val payload = buildSignedPeerRegisterBody(
                networkId,
                localNodeId,
                overlayIpv6,
                certHex,
                timestampMs,
                memberSignPrivateHex
            )
            if (payload.isBlank()) {
                Log.w(TAG, "Peer directory sync skipped: failed to sign register payload")
                return
            }

            val url = java.net.URL("https://yipmesh.tech/api/mesh/peers/register")
            val conn = (url.openConnection() as java.net.HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 4000
                readTimeout = 4000
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
            }
            conn.outputStream.use { os ->
                os.write(payload.toByteArray(Charsets.UTF_8))
            }
            val code = conn.responseCode
            if (code in 200..299) {
                val body = conn.inputStream.bufferedReader().use { it.readText() }
                val resp = JSONObject(body)
                val peers = resp.optJSONArray("peers")
                if (peers != null) {
                    val peerIds = org.json.JSONArray()
                    for (i in 0 until peers.length()) {
                        val entry = peers.optJSONObject(i) ?: continue
                        val peerNodeId = entry.optString("node_id", "")
                        if (peerNodeId.isNotBlank() && peerNodeId != localNodeId) {
                            peerIds.put(peerNodeId)
                        }
                    }
                    if (peerIds.length() > 0) {
                        lookupPeers(handle, peerIds.toString())
                    }
                }
            } else {
                Log.w(TAG, "Peer directory sync rejected with HTTP $code")
            }
            conn.disconnect()
        } catch (e: Exception) {
            Log.d(TAG, "Peer directory sync skipped: ${e.message}")
        }
    }

    private fun formatRate(bytesPerSec: Long): String {
        if (bytesPerSec < 1024) return "$bytesPerSec B/s"
        val exp = (Math.log(bytesPerSec.toDouble()) / Math.log(1024.0)).toInt()
        val pre = "KMGTPE"[exp - 1]
        return String.format(Locale.US, "%.1f %cB/s", bytesPerSec / Math.pow(1024.0, exp.toDouble()), pre)
    }
}
