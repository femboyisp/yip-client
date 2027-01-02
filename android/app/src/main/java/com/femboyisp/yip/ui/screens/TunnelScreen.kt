package com.femboyisp.yip.ui.screens

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowForwardIos
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.femboyisp.yip.data.connectionNote
import com.femboyisp.yip.data.ConnectionStatus
import com.femboyisp.yip.data.MainButtonAction
import com.femboyisp.yip.data.NO_DATA_DASH
import com.femboyisp.yip.data.mainButtonAction
import com.femboyisp.yip.data.tunnelNotice
import com.femboyisp.yip.data.Profile
import com.femboyisp.yip.data.VpnRepository
import com.femboyisp.yip.data.formatMbps
import com.femboyisp.yip.qr.TicketEnrolment
import com.femboyisp.yip.ui.components.StatusBadge
import com.femboyisp.yip.ui.components.TactileConnectButton
import com.femboyisp.yip.ui.theme.CardBorder
import com.femboyisp.yip.ui.theme.ConnectedGreen
import com.femboyisp.yip.ui.theme.NeonOrange
import com.femboyisp.yip.ui.theme.OledBlack
import com.femboyisp.yip.ui.theme.SurfaceCard
import com.femboyisp.yip.ui.theme.SurfaceElevated
import com.femboyisp.yip.ui.theme.TextPrimary
import com.femboyisp.yip.ui.theme.TextSecondary
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TunnelScreen(
    repository: VpnRepository = VpnRepository.current,
    onScanQrClick: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    val vpnState by repository.vpnState.collectAsStateWithLifecycle()
    val activeProfile by repository.activeProfile.collectAsStateWithLifecycle()
    val profiles by repository.profiles.collectAsStateWithLifecycle()
    val tunnelProfileId by repository.tunnelProfileId.collectAsStateWithLifecycle()
    val profilesUnreadable by repository.profilesUnreadable.collectAsStateWithLifecycle()
    val saveError by repository.saveError.collectAsStateWithLifecycle()
    val connectError by repository.connectError.collectAsStateWithLifecycle()
    val peers by repository.peers.collectAsStateWithLifecycle()

    val context = LocalContext.current
    val clipboardManager = LocalClipboardManager.current
    var showProfileSheet by remember { mutableStateOf(false) }
    // The profile the running tunnel uses, waiting for "remove and disconnect".
    var confirmRemoval by remember { mutableStateOf<Profile?>(null) }
    var confirmStartOver by remember { mutableStateOf(false) }
    var showProfileEditor by remember { mutableStateOf(false) }
    var editingProfile by remember { mutableStateOf<Profile?>(null) }
    val sheetState = rememberModalBottomSheetState()

    val scrollState = rememberScrollState()

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(OledBlack)
            .verticalScroll(scrollState)
            .padding(horizontal = 20.dp, vertical = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        // Top Bar: Screen Title & Status Pill
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 24.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column {
                Text(
                    text = "YIP",
                    style = MaterialTheme.typography.titleLarge,
                    color = TextPrimary,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 1.sp
                )
                Text(
                    text = "Post-Quantum Tunnel",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSecondary
                )
            }

            StatusBadge(status = vpnState.status)
        }

        Spacer(modifier = Modifier.height(16.dp))

        // Large Tactile Connect Button
        TactileConnectButton(
            vpnState = vpnState,
            onClick = {
                when (mainButtonAction(vpnState.status, activeProfile != null, profiles.isNotEmpty())) {
                    MainButtonAction.TOGGLE -> repository.toggleConnect()
                    MainButtonAction.DISCONNECT -> repository.disconnect()
                    MainButtonAction.OPEN_PROFILES -> {
                        Toast.makeText(context, "Choose a profile first", Toast.LENGTH_SHORT).show()
                        showProfileSheet = true
                    }
                    MainButtonAction.OPEN_SCANNER -> {
                        Toast.makeText(context, "Scan a QR code to enroll first", Toast.LENGTH_SHORT).show()
                        onScanQrClick()
                    }
                }
            },
            modifier = Modifier.padding(vertical = 12.dp)
        )

        Spacer(modifier = Modifier.height(24.dp))

        // Assigned IPv6 Pill
        val displayIp = vpnState.overlayIp ?: "Not Enrolled"
        Row(
            modifier = Modifier
                .clip(RoundedCornerShape(50))
                .background(SurfaceCard)
                .border(width = 1.dp, color = CardBorder, shape = RoundedCornerShape(50))
                .clickable {
                    clipboardManager.setText(AnnotatedString(displayIp))
                    Toast.makeText(context, "Overlay IPv6 copied", Toast.LENGTH_SHORT).show()
                }
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(6.dp)
                    .clip(CircleShape)
                    .background(if (vpnState.connected) ConnectedGreen else TextSecondary)
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = displayIp,
                color = if (vpnState.connected) ConnectedGreen else TextPrimary,
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
                fontWeight = FontWeight.Medium
            )
            Spacer(modifier = Modifier.width(10.dp))
            Icon(
                imageVector = Icons.Filled.ContentCopy,
                contentDescription = "Copy IPv6 Address",
                tint = TextSecondary,
                modifier = Modifier.size(14.dp)
            )
        }

        Spacer(modifier = Modifier.height(24.dp))

        // Live Throughput Chips Row
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            ThroughputChip(
                label = "DOWN",
                // Not measured yet (the first reading): a dash, not 0.0.
                value = formatMbps(vpnState.downMbps) ?: NO_DATA_DASH,
                unit = "Mbps",
                icon = Icons.Filled.ArrowDownward,
                accentColor = if (vpnState.downMbps == null) TextSecondary else ConnectedGreen,
                modifier = Modifier.weight(1f)
            )
            ThroughputChip(
                label = "UP",
                value = formatMbps(vpnState.upMbps) ?: NO_DATA_DASH,
                unit = "Mbps",
                icon = Icons.Filled.ArrowUpward,
                accentColor = if (vpnState.upMbps == null) TextSecondary else NeonOrange,
                modifier = Modifier.weight(1f)
            )
            ThroughputChip(
                label = "RTT",
                // Not measured: a dash, not a green 0.0; below 1 ms: "<1".
                value = vpnState.rttMs.let { rtt ->
                    when {
                        rtt == null -> NO_DATA_DASH
                        rtt < 1.0 -> "<1"
                        else -> String.format(Locale.US, "%.1f", rtt)
                    }
                },
                unit = "ms",
                icon = Icons.Filled.Speed,
                accentColor = vpnState.rttMs.let { rtt ->
                    when {
                        rtt == null -> TextSecondary
                        rtt < 30.0 -> ConnectedGreen
                        else -> NeonOrange
                    }
                },
                modifier = Modifier.weight(1f)
            )
        }

        Spacer(modifier = Modifier.height(24.dp))

        for (why in listOfNotNull(connectError, profilesUnreadable, saveError)) {
            Text(
                text = why,
                style = MaterialTheme.typography.bodySmall,
                color = Color(0xFFEF4444),
                modifier = Modifier.fillMaxWidth().padding(bottom = 12.dp)
            )
        }
        if (profilesUnreadable != null) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                TextButton(onClick = { repository.retryLoadingProfiles() }) {
                    Text("Try again", color = NeonOrange)
                }
                TextButton(onClick = { confirmStartOver = true }) {
                    Text("Start over", color = TextSecondary)
                }
            }
        }

        connectionNote(vpnState.status, peers)?.let { note ->
            Text(
                text = note,
                style = MaterialTheme.typography.bodySmall,
                color = TextSecondary,
                modifier = Modifier.fillMaxWidth().padding(bottom = 12.dp)
            )
        }

        // The tunnel keeps the profile it was started with.
        tunnelNotice(vpnState.status, profiles.firstOrNull { it.id == tunnelProfileId }, activeProfile)?.let { notice ->
            Text(
                text = notice,
                style = MaterialTheme.typography.bodySmall,
                color = NeonOrange,
                modifier = Modifier.fillMaxWidth().padding(bottom = 12.dp)
            )
        }

        // Active Profile Card
        Card(
            modifier = Modifier
                .fillMaxWidth()
                .border(width = 1.dp, color = CardBorder, shape = RoundedCornerShape(16.dp))
                .clickable { showProfileSheet = true },
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(containerColor = SurfaceCard)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(18.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.weight(1f)
                ) {
                    Box(
                        modifier = Modifier
                            .size(42.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(SurfaceElevated)
                            .border(1.dp, CardBorder, RoundedCornerShape(10.dp)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Public,
                            contentDescription = "Active Profile",
                            tint = NeonOrange,
                            modifier = Modifier.size(22.dp)
                        )
                    }

                    Spacer(modifier = Modifier.width(14.dp))

                    Column {
                        Text(
                            text = "ACTIVE PROFILE",
                            style = MaterialTheme.typography.labelMedium,
                            color = TextSecondary,
                            fontSize = 11.sp
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = activeProfile?.name
                                ?: if (profiles.isEmpty()) "No Profile Enrolled" else "No Profile Selected",
                            style = MaterialTheme.typography.titleMedium,
                            color = if (activeProfile != null) TextPrimary else TextSecondary,
                            fontWeight = FontWeight.SemiBold
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = activeProfile?.networkId
                                ?: if (profiles.isEmpty()) "Scan QR or tap to enroll" else "Tap to choose one",
                            style = MaterialTheme.typography.bodySmall,
                            color = TextSecondary
                        )
                    }
                }

                Icon(
                    imageVector = Icons.AutoMirrored.Filled.ArrowForwardIos,
                    contentDescription = "Switch Network Profile",
                    tint = TextSecondary,
                    modifier = Modifier.size(16.dp)
                )
            }
        }
    }

    // Modal Bottom Sheet for switching networks
    confirmRemoval?.let { profile ->
        AlertDialog(
            onDismissRequest = { confirmRemoval = null },
            containerColor = SurfaceCard,
            title = { Text("Remove the profile in use?", color = TextPrimary, fontWeight = FontWeight.Bold) },
            text = {
                Text(
                    "The tunnel runs on \"${TicketEnrolment.displaySafe(profile.name)}\". Removing the profile disconnects the tunnel; no other profile is connected by itself.",
                    color = TextSecondary
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    repository.removeProfile(profile.id)
                    confirmRemoval = null
                }) { Text("Remove and disconnect", color = NeonOrange) }
            },
            dismissButton = {
                TextButton(onClick = { confirmRemoval = null }) { Text("Cancel", color = TextSecondary) }
            }
        )
    }

    if (confirmStartOver) {
        AlertDialog(
            onDismissRequest = { confirmStartOver = false },
            containerColor = SurfaceCard,
            title = { Text("Start with an empty list?", color = TextPrimary, fontWeight = FontWeight.Bold) },
            text = {
                Text(
                    "Your saved networks and their keys won't be shown again, and this can't be undone in the app. Add them again with new tickets or restore your key backup.",
                    color = TextSecondary
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    repository.startOverUnreadableProfiles()
                    confirmStartOver = false
                }) { Text("Start over", color = NeonOrange) }
            },
            dismissButton = {
                TextButton(onClick = { confirmStartOver = false }) { Text("Cancel", color = TextSecondary) }
            }
        )
    }

    if (showProfileSheet) {
        ModalBottomSheet(
            onDismissRequest = { showProfileSheet = false },
            sheetState = sheetState,
            containerColor = SurfaceElevated,
            contentColor = TextPrimary,
            dragHandle = {
                Box(
                    modifier = Modifier
                        .padding(top = 12.dp, bottom = 8.dp)
                        .size(width = 36.dp, height = 4.dp)
                        .clip(CircleShape)
                        .background(CardBorder)
                )
            }
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 12.dp)
            ) {
                Text(
                    text = "Switch Network Profile",
                    style = MaterialTheme.typography.titleMedium,
                    color = TextPrimary,
                    fontWeight = FontWeight.Bold
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "Select an enrolled mesh network configuration",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSecondary
                )

                Spacer(modifier = Modifier.height(16.dp))

                profiles.forEach { profile ->
                    val isSelected = profile.id == activeProfile?.id
                    ProfileItemRow(
                        profile = profile,
                        isSelected = isSelected,
                        onClick = {
                            repository.switchProfile(profile)
                            showProfileSheet = false
                        },
                        onEdit = {
                            editingProfile = profile
                            showProfileSheet = false
                            showProfileEditor = true
                        },
                        onDelete = {
                            if (repository.removalStopsTunnel(profile.id)) {
                                confirmRemoval = profile
                            } else {
                                repository.removeProfile(profile.id)
                            }
                        }
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                }

                Spacer(modifier = Modifier.height(8.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    OutlinedButton(
                        onClick = {
                            editingProfile = null
                            showProfileSheet = false
                            showProfileEditor = true
                        },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.outlinedButtonColors(
                            contentColor = TextPrimary
                        ),
                        border = BorderStroke(1.dp, CardBorder)
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Add,
                            contentDescription = "Add Profile",
                            tint = NeonOrange,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = "Add Profile",
                            style = MaterialTheme.typography.labelMedium
                        )
                    }

                    OutlinedButton(
                        onClick = {
                            showProfileSheet = false
                            onScanQrClick()
                        },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.outlinedButtonColors(
                            contentColor = TextPrimary
                        ),
                        border = BorderStroke(1.dp, CardBorder)
                    ) {
                        Icon(
                            imageVector = Icons.Filled.QrCodeScanner,
                            contentDescription = "Scan QR Ticket",
                            tint = NeonOrange,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = "Scan QR",
                            style = MaterialTheme.typography.labelMedium
                        )
                    }
                }

                Spacer(modifier = Modifier.height(24.dp))
            }
        }
    }

    if (showProfileEditor) {
        ProfileEditorDialog(
            existing = editingProfile,
            onDismiss = { showProfileEditor = false },
            onSave = { saved ->
                if (editingProfile != null) {
                    repository.updateProfile(saved)
                } else {
                    repository.enrollProfile(saved)
                }
                showProfileEditor = false
            }
        )
    }
}

@Composable
private fun ProfileItemRow(
    profile: Profile,
    isSelected: Boolean,
    onClick: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(if (isSelected) SurfaceCard else Color(0xFF141414))
            .border(
                width = 1.dp,
                color = if (isSelected) NeonOrange else CardBorder,
                shape = RoundedCornerShape(12.dp)
            )
            .clickable(onClick = onClick)
            .padding(14.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = profile.name,
                color = TextPrimary,
                fontWeight = FontWeight.SemiBold,
                fontSize = 15.sp
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = "${profile.networkId} · ${profile.overlayIp}",
                color = TextSecondary,
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp
            )
        }

        Row(verticalAlignment = Alignment.CenterVertically) {
            if (isSelected) {
                Box(
                    modifier = Modifier
                        .size(22.dp)
                        .clip(CircleShape)
                        .background(NeonOrange),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Filled.Check,
                        contentDescription = "Selected",
                        tint = OledBlack,
                        modifier = Modifier.size(14.dp)
                    )
                }
            }
            IconButton(onClick = onEdit) {
                Icon(
                    imageVector = Icons.Filled.Edit,
                    contentDescription = "Edit Profile",
                    tint = TextSecondary,
                    modifier = Modifier.size(18.dp)
                )
            }
            IconButton(onClick = onDelete) {
                Icon(
                    imageVector = Icons.Filled.Delete,
                    contentDescription = "Remove Profile",
                    tint = Color(0xFFEF4444),
                    modifier = Modifier.size(18.dp)
                )
            }
        }
    }
}

@Composable
private fun ProfileEditorDialog(
    existing: Profile?,
    onDismiss: () -> Unit,
    onSave: (Profile) -> Unit
) {
    var name by remember { mutableStateOf(existing?.name ?: "") }
    var networkId by remember { mutableStateOf(existing?.networkId ?: "sandbox-mesh") }
    var overlayIp by remember { mutableStateOf(existing?.overlayIp ?: "fd00:7969:70::42/64") }
    var endpoint by remember { mutableStateOf(existing?.endpoint ?: "94.156.238.77:4444") }
    var routeMode by remember {
        mutableStateOf(existing?.routeMode?.effective() ?: com.femboyisp.yip.data.RouteMode.MESH_ONLY)
    }

    val fieldColors = OutlinedTextFieldDefaults.colors(
        focusedContainerColor = SurfaceElevated,
        unfocusedContainerColor = SurfaceElevated,
        focusedBorderColor = NeonOrange,
        unfocusedBorderColor = CardBorder,
        cursorColor = NeonOrange
    )
    val monoStyle = androidx.compose.ui.text.TextStyle(
        fontFamily = FontFamily.Monospace,
        fontSize = 12.sp,
        color = TextPrimary
    )

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = SurfaceCard,
        title = {
            Text(
                text = if (existing == null) "Add Network Profile" else "Edit Network Profile",
                color = TextPrimary,
                fontWeight = FontWeight.Bold
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("Name", color = TextSecondary, fontSize = 11.sp) },
                    singleLine = true,
                    colors = fieldColors,
                    textStyle = androidx.compose.ui.text.TextStyle(fontSize = 13.sp, color = TextPrimary),
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = networkId,
                    onValueChange = { networkId = it },
                    label = { Text("Network ID", color = TextSecondary, fontSize = 11.sp) },
                    singleLine = true,
                    colors = fieldColors,
                    textStyle = monoStyle,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = overlayIp,
                    onValueChange = { overlayIp = it },
                    label = { Text("Overlay IPv6", color = TextSecondary, fontSize = 11.sp) },
                    singleLine = true,
                    colors = fieldColors,
                    textStyle = monoStyle,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = endpoint,
                    onValueChange = { endpoint = it },
                    label = { Text("Endpoint", color = TextSecondary, fontSize = 11.sp) },
                    singleLine = true,
                    colors = fieldColors,
                    textStyle = monoStyle,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    com.femboyisp.yip.data.RouteMode.selectable.forEach { mode ->
                        val selected = routeMode == mode
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(6.dp))
                                .background(if (selected) NeonOrange else SurfaceElevated)
                                .border(1.dp, if (selected) NeonOrange else CardBorder, RoundedCornerShape(6.dp))
                                .clickable { routeMode = mode }
                                .padding(vertical = 6.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = mode.label,
                                fontSize = 10.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = if (selected) OledBlack else TextPrimary
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val cleanNet = networkId.trim()
                    val cleanIp = overlayIp.trim()
                    if (cleanNet.isNotEmpty() && cleanIp.isNotEmpty()) {
                        onSave(
                            com.femboyisp.yip.data.editedProfile(
                                existing = existing,
                                name = name.trim().ifEmpty { cleanNet },
                                networkId = cleanNet,
                                overlayIp = cleanIp,
                                endpoint = endpoint.trim(),
                                routeMode = routeMode
                            )
                        )
                    }
                },
                colors = ButtonDefaults.buttonColors(containerColor = NeonOrange, contentColor = OledBlack)
            ) {
                Text("Save", fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = TextSecondary)
            }
        }
    )
}

@Composable
private fun ThroughputChip(
    label: String,
    value: String,
    unit: String,
    icon: ImageVector,
    accentColor: Color,
    modifier: Modifier = Modifier
) {
    Card(
        modifier = modifier
            .border(width = 1.dp, color = CardBorder, shape = RoundedCornerShape(12.dp)),
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = SurfaceCard)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 10.dp, vertical = 12.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.Center
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = label,
                    tint = accentColor,
                    modifier = Modifier.size(12.dp)
                )
                Spacer(modifier = Modifier.width(4.dp))
                Text(
                    text = label,
                    fontFamily = FontFamily.Monospace,
                    color = TextSecondary,
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Medium
                )
            }

            Spacer(modifier = Modifier.height(6.dp))

            Text(
                text = value,
                color = TextPrimary,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                fontSize = 16.sp
            )

            Text(
                text = unit,
                fontFamily = FontFamily.Monospace,
                color = TextSecondary,
                fontSize = 10.sp
            )
        }
    }
}
