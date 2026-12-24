package com.femboyisp.yip

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import com.femboyisp.yip.data.VpnRepository
import com.femboyisp.yip.qr.QrParser
import com.femboyisp.yip.qr.QrTicketResult
import com.femboyisp.yip.ui.screens.MainScreen
import com.femboyisp.yip.ui.theme.YipTheme

class MainActivity : ComponentActivity() {

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            VpnRepository.current.connect()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        VpnRepository.initialize(applicationContext)
        // The phrase older versions stored never backed up the keys (#114):
        // delete it at start, and Settings says a new backup is needed.
        Thread {
            com.femboyisp.yip.security.KeystoreVault.deleteLegacyMnemonic(applicationContext)
        }.start()
        VpnRepository.current.vpnPrepareHandler = {
            val prepareIntent = VpnService.prepare(this)
            if (prepareIntent != null) {
                vpnPermissionLauncher.launch(prepareIntent)
                false
            } else {
                true
            }
        }

        if (savedInstanceState == null) {
            handleIntentUri(intent)
        }

        setContent {
            YipTheme {
                MainScreen()
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntentUri(intent)
    }

    private fun handleIntentUri(intent: Intent?) {
        val uri = intent?.data ?: return
        if (uri.scheme?.equals("yip", ignoreCase = true) == true) {
            val raw = uri.toString()
            when (val result = QrParser.parseTicket(raw)) {
                is QrTicketResult.Success -> {
                    val profile = result.ticket.toProfile()
                    VpnRepository.current.enrollProfile(profile)
                }
                is QrTicketResult.Error -> {
                    Log.e("MainActivity", "Failed to parse ticket URI: ${result.message}")
                }
            }
        }
    }
}
