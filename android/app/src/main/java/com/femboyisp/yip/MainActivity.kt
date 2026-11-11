package com.femboyisp.yip

import android.app.Activity
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import com.femboyisp.yip.data.VpnRepository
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
        VpnRepository.current.vpnPrepareHandler = {
            val prepareIntent = VpnService.prepare(this)
            if (prepareIntent != null) {
                vpnPermissionLauncher.launch(prepareIntent)
                false
            } else {
                true
            }
        }

        setContent {
            YipTheme {
                MainScreen()
            }
        }
    }
}
