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
import androidx.compose.runtime.DisposableEffect
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import com.femboyisp.yip.data.VpnRepository
import android.widget.Toast
import com.femboyisp.yip.data.EnrolResult
import com.femboyisp.yip.qr.OpenTicketPreviews
import com.femboyisp.yip.qr.QrParser
import com.femboyisp.yip.qr.QrTicketResult
import com.femboyisp.yip.qr.TicketEnrolment
import com.femboyisp.yip.qr.TicketPreview
import com.femboyisp.yip.qr.PendingLinkGate
import com.femboyisp.yip.qr.TicketPreviewDialog
import com.femboyisp.yip.qr.TicketSource
import com.femboyisp.yip.ui.screens.MainScreen
import com.femboyisp.yip.ui.theme.YipTheme

/** Keeps an open link preview when the screen rotates. */
class PendingLinks : ViewModel() {
    val gate = PendingLinkGate()
}

class MainActivity : ComponentActivity() {

    // A yip:// link waiting for the user's decision. Nothing is stored and
    // the active profile is not touched until they confirm.
    private val links by lazy { ViewModelProvider(this)[PendingLinks::class.java].gate }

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
        // The service may have kept a tunnel running while the app was gone.
        VpnRepository.current.restoreRunningTunnel(YipVpnService.runningProfileId)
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
                links.shown?.let { preview ->
                    DisposableEffect(Unit) {
                        OpenTicketPreviews.linkPreviewOpen = true
                        onDispose { OpenTicketPreviews.linkPreviewOpen = false }
                    }
                    TicketPreviewDialog(
                        preview = preview,
                        onAdd = { switchTo -> addPendingLink(preview, switchTo) },
                        onCancel = { links.cancel() },
                        notice = links.notice
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntentUri(intent)
    }

    // A yip:// link is only previewed here: any app or web page can open
    // one, so it never enrols, replaces or switches a profile by itself.
    private fun handleIntentUri(intent: Intent?) {
        val uri = intent?.data ?: return
        if (uri.scheme?.equals("yip", ignoreCase = true) != true) return
        // While a preview is open a new link is ignored, so the user never
        // confirms anything other than what they read.
        if (links.ignoreIfBusy()) {
            if (links.shown == null) {
                // The QR scanner's preview is open: decide on that one first.
                Toast.makeText(this, "A ticket preview is open. The yip:// link was ignored.", Toast.LENGTH_LONG).show()
            }
            return
        }
        val preview = linkPreview(uri.scheme, uri.toString()) ?: return
        links.show(preview)
    }

    private fun linkPreview(scheme: String?, raw: String): TicketPreview? {
        if (scheme?.equals("yip", ignoreCase = true) != true) return null
        return when (val result = QrParser.parseTicket(raw)) {
            is QrTicketResult.Success -> TicketEnrolment.preview(
                result.ticket,
                VpnRepository.current.loadedProfiles(),
                TicketSource.LINK
            )
            is QrTicketResult.Error -> {
                Log.e("MainActivity", "Failed to parse ticket URI: ${result.message}")
                Toast.makeText(this, "This yip:// link is not a valid ticket", Toast.LENGTH_LONG).show()
                null
            }
        }
    }

    private fun addPendingLink(preview: TicketPreview, switchTo: Boolean) {
        // Acts only on the preview that is on screen.
        if (links.take(preview) == null) return
        val message = when (val result = TicketEnrolment.add(VpnRepository.current, preview, switchTo)) {
            is EnrolResult.Added -> if (switchTo) "Added and switched" else "Added"
            is EnrolResult.Refused -> result.reason
        }
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }
}
