package com.femboyisp.yip

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.util.Log
import androidx.activity.enableEdgeToEdge

class MainActivity : TauriActivity() {

    companion object {
        private const val TAG = "MainActivity"
        const val VPN_PREPARE_REQUEST_CODE = 0x5949 // "YI"
        const val ACTION_VPN_PREPARED = "com.femboyisp.yip.VPN_PREPARED"
        const val EXTRA_PREPARE_RESULT = "com.femboyisp.yip.EXTRA_PREPARE_RESULT"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        checkAndPrepareVpn()
    }

    /**
     * Checks if VPN permissions are already granted.
     * If not, prompts the user via the system VPN consent dialog.
     * Returns true if permission is already granted, false if dialog was launched.
     */
    fun checkAndPrepareVpn(): Boolean {
        val prepareIntent: Intent? = VpnService.prepare(this)
        return if (prepareIntent != null) {
            Log.i(TAG, "VPN permission required, launching system prepare dialog")
            startActivityForResult(prepareIntent, VPN_PREPARE_REQUEST_CODE)
            false
        } else {
            Log.i(TAG, "VPN permission already granted")
            onVpnPrepared(isGranted = true)
            true
        }
    }

    /**
     * Launches the YipVpnService with the provided configuration JSON payload.
     */
    fun startVpnService(configJson: String) {
        if (!checkAndPrepareVpn()) {
            Log.w(TAG, "Cannot start VPN service until system preparation is complete")
            return
        }
        val intent = Intent(this, YipVpnService::class.java).apply {
            action = YipVpnService.ACTION_CONNECT
            putExtra(YipVpnService.EXTRA_CONFIG_JSON, configJson)
        }
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    /**
     * Requests the YipVpnService to disconnect and shut down the active tunnel.
     */
    fun stopVpnService() {
        val intent = Intent(this, YipVpnService::class.java).apply {
            action = YipVpnService.ACTION_DISCONNECT
        }
        startService(intent)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_PREPARE_REQUEST_CODE) {
            val isGranted = (resultCode == Activity.RESULT_OK)
            if (isGranted) {
                Log.i(TAG, "VPN permission granted by user")
            } else {
                Log.w(TAG, "VPN permission denied by user (resultCode=$resultCode)")
            }
            onVpnPrepared(isGranted)
        }
    }

    private fun onVpnPrepared(isGranted: Boolean) {
        val broadcastIntent = Intent(ACTION_VPN_PREPARED).apply {
            putExtra(EXTRA_PREPARE_RESULT, isGranted)
            setPackage(packageName)
        }
        sendBroadcast(broadcastIntent)
    }
}
