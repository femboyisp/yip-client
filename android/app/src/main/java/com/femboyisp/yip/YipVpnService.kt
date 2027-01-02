package com.femboyisp.yip

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import android.util.Log
import org.json.JSONObject
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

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

        /** Shortest time between two rebuilds of the interface for new routes. */
        private const val ROUTE_UPDATE_INTERVAL_MS = 5_000L

        /**
         * The profile the running tunnel was started with, null when none
         * runs. MainActivity hands it to the repository when the app comes
         * back while the service kept running.
         */
        @Volatile
        var runningProfileId: String? = null
            private set
    }

    private external fun startTunnel(tunFd: Int, configJson: String, socketProtector: Any): Long
    private external fun stopTunnel(handle: Long)

    /** The native side owns and closes `tunFd` from this call on, also on failure. */
    private external fun replaceTunFd(handle: Long, tunFd: Int): Boolean
    private external fun networkChanged(handle: Long)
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

    /**
     * Runs every start, stop and interface change in order, off the main
     * thread: starting looks up relay names, which can take long.
     */
    private val control = Executors.newSingleThreadExecutor()

    /** Counts connect and disconnect requests, so a slow start sees it is outdated. */
    private val request = AtomicInteger()

    @Volatile
    private var tunnelHandle: Long = 0L

    /** Whether the app and the notification show a running tunnel. Guarded by this. */
    private var shown = false

    /** The last start the system delivered. Guarded by this. */
    private var lastStartId = 0

    /** The config the running tunnel was started with; only used on [control]. */
    private var activeConfig: JSONObject? = null

    /** Watches the phone's own network while a tunnel runs; only used on [control]. */
    private var networkWatch: ConnectivityManager.NetworkCallback? = null

    /** Peer addresses the interface has routes to. */
    @Volatile
    private var routedPeers: Set<String> = emptySet()

    /** When the interface was last built; only used on the telemetry thread. */
    private var lastRouteUpdateMs: Long = 0L
    private var telemetryExecutor: ScheduledExecutorService? = null
    private var lastRxBytes: Long = 0L
    private var lastTxBytes: Long = 0L
    private var lastTimestampMs: Long = 0L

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
                        synchronized(this) { lastStartId = startId }
                        abortWithError("the configuration is missing")
                        return START_NOT_STICKY
                    }
                    Log.i(TAG, "Handling ACTION_CONNECT request")
                    connect(configJson, startId)
                    // After the system kills the service it starts it with
                    // this intent again: without one there is no config.
                    return START_REDELIVER_INTENT
                }
            }
        }
        return START_NOT_STICKY
    }

    /** Stops the native tunnel, if one runs. Only used on [control]. */
    private fun teardownTunnel() {
        stopTelemetryUpdates()
        stopNetworkWatch()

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

        activeConfig = null
        routedPeers = emptySet()
    }

    private fun showForeground(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    /** Ends the service after a failed start, unless a newer request replaced it. */
    private fun abortWithError(message: String, id: Int = request.get()) {
        synchronized(this) {
            if (outdated(id)) {
                Log.w(TAG, "An outdated start failed: $message")
                return
            }
            abortNow(message)
        }
    }

    private fun abortNow(message: String) {
        Log.e(TAG, "Aborting VPN service: $message")
        createNotificationChannel()
        val notif = buildNotification("Connection Failed", message)
        try {
            showForeground(notif)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
        } catch (t: Throwable) {
            Log.w(TAG, "Failed starting/stopping foreground on abort: ${t.message}")
        }
        com.femboyisp.yip.data.VpnRepository.current.onTunnelFailed(message)
        // Does nothing if a newer start is on its way.
        stopSelf(lastStartId)
    }

    private fun connect(configJson: String, startId: Int) {
        // First, so that an older start that fails now does not end this one.
        val id = synchronized(this) {
            lastStartId = startId
            request.incrementAndGet()
        }
        // The system allows only a few seconds until this.
        createNotificationChannel()
        try {
            showForeground(buildNotification("Connecting", "Starting the tunnel"))
        } catch (t: Throwable) {
            Log.w(TAG, "Failed to enter the foreground: ${t.message}")
        }
        control.execute { startRequested(configJson, id) }
    }

    /** Whether a newer connect or disconnect replaced request `id`. */
    private fun outdated(id: Int) = request.get() != id

    private fun startRequested(configJson: String, id: Int) {
        if (outdated(id)) return
        teardownTunnel()

        if (configJson.isBlank()) {
            abortWithError("the configuration is empty", id)
            return
        }

        val parsedConfig = try {
            JSONObject(configJson)
        } catch (e: Exception) {
            abortWithError("the configuration can't be read", id)
            return
        }

        val overlayIpv6 = parsedConfig.optString("overlay_ipv6").takeIf { it.isNotBlank() }
        if (overlayIpv6 == null) {
            abortWithError("the profile has no address", id)
            return
        }

        val networkId = parsedConfig.optString("network_id").takeIf { it.isNotBlank() }
        if (networkId == null) {
            abortWithError("the profile has no network ID", id)
            return
        }

        // Peers known at the start have no routes yet: the engine reports them.
        val pfd = try {
            buildInterface(parsedConfig, overlayIpv6, emptySet()).establish()
        } catch (e: Exception) {
            Log.e(TAG, "Failed to establish VPN interface: ${e.message}", e)
            // Reports the disconnect too, so the app does not stay in
            // "connecting" with the tunnel's profile id.
            abortWithError("Android refused the VPN interface: ${e.message}", id)
            return
        }

        if (pfd == null) {
            abortWithError("yip is no longer allowed to set up a VPN. Connect again to allow it", id)
            return
        }

        val startNetwork = connectivity()?.activeNetwork
        val rawFd = pfd.detachFd()
        var reason = "the tunnel could not be started"
        val handle = try {
            startTunnel(rawFd, parsedConfig.toString(), this)
        } catch (e: UnsatisfiedLinkError) {
            // The native side never got the descriptor.
            ParcelFileDescriptor.adoptFd(rawFd).close()
            Log.e(TAG, "Native library not available: ${e.message}", e)
            reason = "this build of the app lacks its tunnel library"
            0L
        } catch (e: Exception) {
            Log.e(TAG, "Native startTunnel threw exception: ${e.message}", e)
            e.message?.let { reason = it }
            0L
        }

        if (handle == 0L) {
            abortWithError(reason, id)
            return
        }

        activeConfig = parsedConfig
        tunnelHandle = handle
        Log.i(TAG, "YIP mobile tunnel started successfully with handle $handle")

        // Not after a disconnect has already been shown.
        val current = synchronized(this) {
            if (!outdated(id)) {
                shown = true
                runningProfileId = tunnelProfileIdFromConfig(configJson)
                com.femboyisp.yip.data.VpnRepository.current.onTunnelConnected(
                    overlayIpv6,
                    networkId,
                    runningProfileId
                )
            }
            !outdated(id)
        }
        if (!current) {
            teardownTunnel()
            return
        }

        startTelemetryUpdates()
        startNetworkWatch(handle, startNetwork)
    }

    private fun connectivity(): ConnectivityManager? = getSystemService(ConnectivityManager::class.java)

    /**
     * Tells the tunnel when the phone moves to another network than [current],
     * the one it started on. This app is kept out of the tunnel, so its default
     * network is the one below. Only used on [control].
     */
    private fun startNetworkWatch(handle: Long, current: Network?) {
        val watch = object : ConnectivityManager.NetworkCallback() {
            // Callbacks come one at a time, on one thread.
            private var network: Network? = current

            override fun onAvailable(network: Network) {
                if (network == this.network) return
                this.network = network
                try {
                    control.execute { if (tunnelHandle == handle) networkChanged(handle) }
                } catch (_: RejectedExecutionException) {
                    // The service is stopping.
                }
            }

            override fun onLost(network: Network) {
                if (network == this.network) this.network = null
            }
        }
        try {
            connectivity()?.registerDefaultNetworkCallback(watch) ?: return
            networkWatch = watch
        } catch (e: RuntimeException) {
            Log.w(TAG, "Can't watch for network changes: ${e.message}")
        }
    }

    private fun stopNetworkWatch() {
        networkWatch?.let { connectivity()?.unregisterNetworkCallback(it) }
        networkWatch = null
    }

    /** The interface for a config, with routes to the given peer addresses. */
    private fun buildInterface(
        parsedConfig: JSONObject,
        overlayIpv6: String,
        peerRoutes: Set<String>
    ): Builder {
        val routeMode = parsedConfig.optString("route_mode", "mesh").lowercase(Locale.ROOT)
        val mtu = parsedConfig.optInt("mtu", 1380)

        val builder = Builder()
            .setSession("yip")
            .setMtu(if (mtu > 0) mtu else 1380)

        builder.addAddress(overlayIpv6, 128)
        // The mesh is IPv6 only. Android blocks a family the interface has no
        // address, route or DNS server for, so let IPv4 pass beside the tunnel.
        builder.allowFamily(OsConstants.AF_INET)

        val dnsServers = mutableListOf<String>()
        val dnsArray = parsedConfig.optJSONArray("dns_servers")
        if (dnsArray != null) {
            for (i in 0 until dnsArray.length()) {
                val s = dnsArray.optString(i).trim()
                if (s.isNotEmpty()) dnsServers.add(s)
            }
        }

        val extraRoutes = mutableListOf<String>()
        val routesArray = parsedConfig.optJSONArray("routes_v6")
        if (routesArray != null) {
            for (i in 0 until routesArray.length()) {
                val r = routesArray.optString(i).trim()
                if (r.isNotEmpty()) extraRoutes.add(r)
            }
        }
        val meshRoutes = com.femboyisp.yip.data.MeshRoutes.forOverlay(overlayIpv6, extraRoutes + peerRoutes)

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

        // With none set, Android keeps using the network's own servers.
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
        return builder
    }

    /**
     * Gives the interface routes to newly found peers. Android fixes the
     * routes when an interface is made, so this makes a new one and moves the
     * running tunnel there; its sessions stay.
     */
    private fun updatePeerRoutes(handle: Long, peerRoutes: Set<String>) {
        val config = activeConfig ?: return
        if (tunnelHandle != handle) return
        try {
            val pfd = buildInterface(config, config.optString("overlay_ipv6"), peerRoutes).establish()
            if (pfd == null) {
                Log.w(TAG, "No interface for the new peer routes")
                return
            }
            if (replaceTunFd(handle, pfd.detachFd())) {
                routedPeers = peerRoutes
            } else {
                Log.w(TAG, "The tunnel did not take the new interface")
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed to update peer routes: ${e.message}", e)
        }
    }

    private fun disconnect() {
        // Shown at once; a start under way notices and stops by itself.
        synchronized(this) {
            request.incrementAndGet()
            shown = false
            runningProfileId = null
            com.femboyisp.yip.data.VpnRepository.current.onTunnelDisconnected()
        }
        control.execute { teardownTunnel() }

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
        // What is queued still runs.
        control.shutdown()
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
        // No earlier reading: the first one has no rate (not measured).
        lastTimestampMs = 0L
        lastRouteUpdateMs = 0L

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
        // Null (not measured) for the first reading, no time passed or a
        // counter reset: never a made-up 0.0.
        val rxMbps = com.femboyisp.yip.data.mbpsBetween(lastRxBytes, lastTimestampMs, currentRxBytes, now)
        val txMbps = com.femboyisp.yip.data.mbpsBetween(lastTxBytes, lastTimestampMs, currentTxBytes, now)
        val timeDeltaSec = if (lastTimestampMs > 0) (now - lastTimestampMs) / 1000.0 else 0.0
        val rxRate = if (rxMbps != null && timeDeltaSec > 0) ((currentRxBytes - lastRxBytes) / timeDeltaSec).toLong() else null
        val txRate = if (txMbps != null && timeDeltaSec > 0) ((currentTxBytes - lastTxBytes) / timeDeltaSec).toLong() else null

        lastRxBytes = currentRxBytes
        lastTxBytes = currentTxBytes
        lastTimestampMs = now

        val throughputText = "Rx: ${rxRate?.let { formatRate(it) } ?: com.femboyisp.yip.data.NO_DATA_DASH} | " +
            "Tx: ${txRate?.let { formatRate(it) } ?: com.femboyisp.yip.data.NO_DATA_DASH}"
        val peerCount = statsObj.optJSONArray("peers")?.length() ?: 0
        val pqcStatusText = "Mesh peers: $peerCount"

        val updatedNotification = buildNotification(throughputText, pqcStatusText)
        val notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
        synchronized(this) {
            // Not again after a disconnect removed it.
            if (shown) notificationManager?.notify(NOTIFICATION_ID, updatedNotification)
        }

        val rxPackets = statsObj.optLong("rx_packets", 0L)
        val replayDrops = statsObj.optLong("replay_drops", 0L)
        // null RTT (not measured) stays null; 0 is below 1 ms.
        val peersList = com.femboyisp.yip.data.parseEnginePeers(statsObj.optJSONArray("peers"))
        val liveRttMs = com.femboyisp.yip.data.VpnRepository.current.computeAveragePeerRttMs(peersList)
        // Peer and relay discovery is handled natively by yip-core's yip-ctrl NetmapDelta
        // stream (configured via control_url / node_id / relays in MobileConfig) rather than
        // unpinned HTTP polling (#84).

        val peerRoutes = com.femboyisp.yip.data.parsePeerRoutes(statsObj.optJSONArray("peer_routes"))
        val routed = routedPeers
        val sinceUpdate = android.os.SystemClock.elapsedRealtime() - lastRouteUpdateMs
        if (!routed.containsAll(peerRoutes) && sinceUpdate >= ROUTE_UPDATE_INTERVAL_MS) {
            lastRouteUpdateMs = android.os.SystemClock.elapsedRealtime()
            try {
                // Routes are only added: the engine drops packets to a peer
                // that is gone.
                control.execute { updatePeerRoutes(handle, routed + peerRoutes) }
            } catch (_: java.util.concurrent.RejectedExecutionException) {
                return
            }
        }

        // A tick still running after the tunnel stopped must not refill the
        // peer list that teardown cleared.
        synchronized(this) {
            if (!shown || tunnelHandle != handle) return
            com.femboyisp.yip.data.VpnRepository.current.updateTelemetryFromStats(
                downMbps = rxMbps,
                upMbps = txMbps,
                rttMs = liveRttMs,
                rxPackets = rxPackets,
                replayDrops = replayDrops,
                peersList = peersList
            )
        }
    }

    private fun formatRate(bytesPerSec: Long): String {
        if (bytesPerSec < 1024) return "$bytesPerSec B/s"
        val exp = (Math.log(bytesPerSec.toDouble()) / Math.log(1024.0)).toInt()
        val pre = "KMGTPE"[exp - 1]
        return String.format(Locale.US, "%.1f %cB/s", bytesPerSec / Math.pow(1024.0, exp.toDouble()), pre)
    }
}

/** The id of the profile a tunnel config was made from, if it says. */
internal fun tunnelProfileIdFromConfig(configJson: String): String? =
    try {
        org.json.JSONObject(configJson).optString("profile_id").takeIf { it.isNotBlank() }
    } catch (_: org.json.JSONException) {
        null
    }
