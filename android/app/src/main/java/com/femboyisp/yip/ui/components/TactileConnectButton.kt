package com.femboyisp.yip.ui.components

import android.os.Build
import android.view.HapticFeedbackConstants
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.femboyisp.yip.data.ConnectionStatus
import com.femboyisp.yip.data.VpnState
import com.femboyisp.yip.ui.theme.CardBorder
import com.femboyisp.yip.ui.theme.ConnectedGreen
import com.femboyisp.yip.ui.theme.NeonOrange
import com.femboyisp.yip.ui.theme.OledBlack
import com.femboyisp.yip.ui.theme.TextPrimary
import com.femboyisp.yip.ui.theme.TextSecondary

@Composable
fun TactileConnectButton(
    vpnState: VpnState,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val view = LocalView.current
    var isPressed by remember { mutableStateOf(false) }

    val scale by animateFloatAsState(
        targetValue = if (isPressed) 0.90f else 1.0f,
        animationSpec = spring(
            dampingRatio = Spring.DampingRatioMediumBouncy,
            stiffness = Spring.StiffnessLow
        ),
        label = "button_scale"
    )

    val infiniteTransition = rememberInfiniteTransition(label = "pulse_glow")
    val glowAlpha by infiniteTransition.animateFloat(
        initialValue = 0.25f,
        targetValue = 0.85f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1300, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "glow_alpha"
    )

    val glowRadiusOffset by infiniteTransition.animateFloat(
        initialValue = 2f,
        targetValue = 14f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1300, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "glow_spread"
    )

    fun triggerHapticFeedback() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
        } else {
            @Suppress("DEPRECATION")
            view.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY)
        }
    }

    val isConnected = vpnState.connected || vpnState.status == ConnectionStatus.CONNECTED
    val isConnecting = vpnState.status == ConnectionStatus.CONNECTING

    val primaryAccent = if (isConnected) NeonOrange else if (isConnecting) NeonOrange else Color(0xFF333333)
    val buttonBg = Color(0xFF090909)

    Box(
        modifier = modifier
            .size(210.dp)
            .scale(scale)
            .drawBehind {
                if (isConnected || isConnecting) {
                    val radius = (size.minDimension / 2f) + glowRadiusOffset.dp.toPx()
                    drawCircle(
                        color = NeonOrange.copy(alpha = glowAlpha * 0.25f),
                        radius = radius,
                        center = center
                    )
                    drawCircle(
                        color = NeonOrange.copy(alpha = glowAlpha * 0.45f),
                        radius = radius - 4.dp.toPx(),
                        style = Stroke(width = 3.dp.toPx()),
                        center = center
                    )
                }
            }
            .clip(CircleShape)
            .background(buttonBg)
            .border(
                width = if (isConnected) 3.dp else 2.dp,
                color = if (isConnected) {
                    NeonOrange.copy(alpha = glowAlpha)
                } else if (isConnecting) {
                    NeonOrange.copy(alpha = glowAlpha)
                } else {
                    CardBorder
                },
                shape = CircleShape
            )
            .pointerInput(vpnState.status) {
                detectTapGestures(
                    onPress = {
                        isPressed = true
                        val released = tryAwaitRelease()
                        isPressed = false
                        if (released) {
                            triggerHapticFeedback()
                            onClick()
                        }
                    }
                )
            },
        contentAlignment = Alignment.Center
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Icon(
                imageVector = Icons.Filled.PowerSettingsNew,
                contentDescription = if (isConnected) "Disconnect" else "Connect",
                tint = if (isConnected) {
                    NeonOrange
                } else if (isConnecting) {
                    NeonOrange.copy(alpha = glowAlpha)
                } else {
                    TextSecondary
                },
                modifier = Modifier.size(54.dp)
            )

            Spacer(modifier = Modifier.height(10.dp))

            Text(
                text = when {
                    isConnected -> "DISCONNECT"
                    isConnecting -> "CONNECTING..."
                    else -> "CONNECT"
                },
                color = when {
                    isConnected -> NeonOrange
                    isConnecting -> NeonOrange
                    else -> TextPrimary
                },
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                fontSize = 13.sp,
                letterSpacing = 1.4.sp
            )

            if (isConnected) {
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "ACTIVE",
                    color = ConnectedGreen,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Medium,
                    fontSize = 10.sp,
                    letterSpacing = 1.2.sp
                )
            }
        }
    }
}
