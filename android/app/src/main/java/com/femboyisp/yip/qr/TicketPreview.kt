package com.femboyisp.yip.qr

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.femboyisp.yip.data.EnrolResult
import com.femboyisp.yip.data.Profile
import com.femboyisp.yip.data.RouteMode
import com.femboyisp.yip.data.VpnRepository
import com.femboyisp.yip.ui.screens.ActionButton
import com.femboyisp.yip.ui.screens.Body
import com.femboyisp.yip.ui.screens.Title
import com.femboyisp.yip.ui.theme.CardBorder
import com.femboyisp.yip.ui.theme.DisconnectedRed
import com.femboyisp.yip.ui.theme.SurfaceCard
import com.femboyisp.yip.ui.theme.SurfaceElevated
import com.femboyisp.yip.ui.theme.TextPrimary
import com.femboyisp.yip.ui.theme.TextSecondary
import com.femboyisp.yip.ui.theme.WarningYellow
import java.security.SecureRandom

/** Where a ticket came from: a link can be opened by any app or web page. */
enum class TicketSource { QR_CODE, LINK }

/**
 * What adding a ticket would do, shown before anything changes.
 *
 * [profile] always has a fresh random id, so a ticket can never name, and
 * so replace, a profile that exists. [sameNetwork] and [sameName] list the
 * existing profiles it could be mistaken for; adding then needs an explicit
 * confirmation.
 */
data class TicketPreview(
    val profile: Profile,
    val source: TicketSource,
    val sameNetwork: List<String>,
    val sameName: List<String>,
    val routeModeNote: String?,
) {
    val needsLookAlikeConfirmation: Boolean
        get() = sameNetwork.isNotEmpty() || sameName.isNotEmpty()

    val keysIncluded: Boolean
        get() = profile.localPrivateHex.isNotBlank() || profile.memberSignPrivateHex.isNotBlank()
}

object TicketEnrolment {
    private val random = SecureRandom()

    /** A random profile id: 16 bytes from the system's secure random, in hex. */
    fun randomProfileId(): String {
        val bytes = ByteArray(16)
        random.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    fun preview(
        ticket: ParsedTicket,
        existing: List<Profile>,
        source: TicketSource,
        newId: () -> String = ::randomProfileId,
    ): TicketPreview {
        // The ticket's own id is not used: the new profile gets a fresh one.
        val profile = ticket.toProfile().copy(id = newId())
        val mode = RouteMode.from(ticket.routeMode)
        val net = profile.networkId.trim()
        val name = profile.name.trim()
        return TicketPreview(
            profile = profile,
            source = source,
            sameNetwork = existing
                .filter { net.isNotEmpty() && it.networkId.trim().equals(net, ignoreCase = true) }
                .map { displaySafe(it.name) },
            sameName = existing
                .filter { it.name.trim().equals(name, ignoreCase = true) }
                .map { displaySafe(it.name) },
            routeModeNote = if (mode.available) null else "not available yet, connects mesh-only",
        )
    }

    /**
     * Add the previewed profile. [switchTo] is true only when the user chose
     * "Add and switch to it"; otherwise the active profile stays as it is.
     */
    fun add(repository: VpnRepository, preview: TicketPreview, switchTo: Boolean): EnrolResult {
        val result = repository.enrollProfile(preview.profile)
        if (switchTo && result is EnrolResult.Added) {
            repository.switchProfile(result.profile)
        }
        return result
    }

    /**
     * Ticket text as yip-core's display_safe shows it: printable ASCII as
     * it is, a backslash doubled, every other character (non-ASCII letters,
     * bidi overrides, control characters) as \u{xxxx}, cut at 160
     * characters. Tested against yip-core's shared vectors.
     */
    fun displaySafe(raw: String): String {
        val out = StringBuilder()
        var count = 0
        var i = 0
        while (i < raw.length) {
            val cp = raw.codePointAt(i)
            i += Character.charCount(cp)
            if (count == MAX_SHOWN) {
                break
            }
            count++
            when {
                cp == '\\'.code -> out.append("\\\\")
                cp in 0x20..0x7e -> out.appendCodePoint(cp)
                else -> out.append("\\u{").append("%04x".format(cp)).append("}")
            }
        }
        val total = raw.codePointCount(0, raw.length)
        if (total > MAX_SHOWN) out.append("... (+${total - MAX_SHOWN} chars)")
        return out.toString()
    }

    private const val MAX_SHOWN = 160

    /** Whether `raw` has characters outside printable ASCII, shown escaped. */
    fun hasUnusualCharacters(raw: String): Boolean = raw.any { it.code !in 0x20..0x7e }

    /** yip-core's network-ID rule: 1 to 64 ASCII letters, digits, '.', '_', '-'. */
    fun isValidNetworkId(id: String): Boolean =
        id.length in 1..64 &&
            id[0].isAsciiLetterOrDigit() &&
            id.all { it.isAsciiLetterOrDigit() || it == '.' || it == '_' || it == '-' }

    private fun Char.isAsciiLetterOrDigit() = this in 'a'..'z' || this in 'A'..'Z' || this in '0'..'9'
}

/** Which ticket previews are open: one at a time. */
object OpenTicketPreviews {
    /** Set by the QR scanner while its preview is open. */
    var qrPreviewOpen by mutableStateOf(false)

    /** Set by MainActivity while a link's preview is on screen. */
    var linkPreviewOpen by mutableStateOf(false)
}

/**
 * The one yip:// link preview on screen. While it is shown a new link is
 * ignored (with a notice), and confirming acts only on the preview that was
 * displayed, so the user never adds anything other than what they read.
 */
class PendingLinkGate(
    /** True while another ticket preview (the QR scanner's) is open. */
    private val otherPreviewOpen: () -> Boolean = { OpenTicketPreviews.qrPreviewOpen },
) {
    var shown by mutableStateOf<TicketPreview?>(null)
        private set
    var notice by mutableStateOf<String?>(null)
        private set

    /** True when a preview is shown: the new link is then ignored. */
    fun ignoreIfBusy(): Boolean {
        if (shown != null) {
            notice = IGNORED
            return true
        }
        return otherPreviewOpen()
    }

    fun show(preview: TicketPreview) {
        if (ignoreIfBusy()) return
        shown = preview
        notice = null
    }

    /** The preview to add when the user confirmed `displayed`, or null. */
    fun take(displayed: TicketPreview): TicketPreview? {
        if (shown !== displayed) return null
        shown = null
        notice = null
        return displayed
    }

    fun cancel() {
        shown = null
        notice = null
    }

    companion object {
        const val IGNORED =
            "Another yip:// link was opened while this one is shown. It was ignored: decide on this one first."
    }
}

/**
 * The preview shown before a ticket from a QR code or a yip:// link is
 * added. Nothing is stored until the user picks "Add" or "Add and switch to
 * it", and only the second one changes the active profile.
 */
@Composable
fun TicketPreviewDialog(
    preview: TicketPreview,
    onAdd: (switchTo: Boolean) -> Unit,
    onCancel: () -> Unit,
    notice: String? = null,
) {
    var lookAlikeConfirmed by remember(preview) { mutableStateOf(false) }
    val canAdd = !preview.needsLookAlikeConfirmation || lookAlikeConfirmed
    val p = preview.profile
    val safe = TicketEnrolment::displaySafe
    AlertDialog(
        onDismissRequest = onCancel,
        containerColor = SurfaceCard,
        shape = RoundedCornerShape(16.dp),
        title = { Title("Add mesh network?") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                if (notice != null) {
                    Body(notice, WarningYellow)
                }
                if (preview.source == TicketSource.LINK) {
                    Body(
                        "This was opened from a link. Any app or web page can open one: add it only if you expected it.",
                        WarningYellow
                    )
                }
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(SurfaceElevated)
                        .border(1.dp, CardBorder, RoundedCornerShape(8.dp))
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    ParameterRow("Name", safe(p.name))
                    ParameterRow("Network ID", safe(p.networkId), isMonospace = true)
                    ParameterRow(
                        "Route mode",
                        preview.routeModeNote?.let { "${p.routeMode.name} ($it)" } ?: p.routeMode.name
                    )
                    ParameterRow(
                        "Endpoint",
                        if (p.endpoint.isBlank()) "Dynamic peer exchange" else safe(p.endpoint),
                        isMonospace = p.endpoint.isNotBlank()
                    )
                    ParameterRow("Overlay IP", safe(p.overlayIp), isMonospace = true)
                    ParameterRow("Private keys", if (preview.keysIncluded) "included" else "none")
                    ParameterRow("Certificate", included(p.memberCertHex))
                    ParameterRow("CA key", included(p.caPublic))
                    ParameterRow("Roots", included(p.rootsHex))
                    ParameterRow("Control ticket", included(p.controlTicket))
                    ParameterRow("Obfuscation key", included(p.obfPskHex))
                    if (p.controlUrl.isNotBlank()) {
                        ParameterRow("Control URL", safe(p.controlUrl), isMonospace = true)
                    }
                    if (p.relays.isNotEmpty()) {
                        ParameterRow("Relays", p.relays.joinToString(", ") { safe(it) }, isMonospace = true)
                    }
                }
                if (TicketEnrolment.hasUnusualCharacters(p.name)) {
                    Body(
                        "The name has characters other than plain ASCII letters, digits and punctuation, shown as \\u{...}. Letters from other alphabets can imitate another name: check it is the one you expect.",
                        WarningYellow
                    )
                }
                Body("It is added as a new profile. No existing profile is replaced.")
                if (preview.sameNetwork.isNotEmpty()) {
                    Body(
                        "You already have a profile for this network: ${preview.sameNetwork.joinToString(", ")}.",
                        DisconnectedRed
                    )
                }
                if (preview.sameName.isNotEmpty()) {
                    Body(
                        "You already have a profile with this name: ${preview.sameName.joinToString(", ")}.",
                        DisconnectedRed
                    )
                }
                if (preview.needsLookAlikeConfirmation) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = lookAlikeConfirmed, onCheckedChange = { lookAlikeConfirmed = it })
                        Body("I want a second profile like this one")
                    }
                }
                ActionButton("Add", enabled = canAdd) { onAdd(false) }
                ActionButton("Add and switch to it", enabled = canAdd) { onAdd(true) }
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(onClick = onCancel) {
                Text("Cancel", color = TextSecondary)
            }
        }
    )
}

@Composable
internal fun ParameterRow(
    label: String,
    value: String,
    valueColor: Color = TextPrimary,
    isMonospace: Boolean = false
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = TextSecondary
        )
        Text(
            text = value,
            style = MaterialTheme.typography.labelSmall.copy(
                fontFamily = if (isMonospace) FontFamily.Monospace else FontFamily.Default,
                fontWeight = FontWeight.SemiBold
            ),
            color = valueColor
        )
    }
}

private fun included(value: String): String = if (value.isNotBlank()) "included" else "none"
