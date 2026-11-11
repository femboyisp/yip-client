package com.femboyisp.yip.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable

private val DarkColorScheme = darkColorScheme(
    primary = NeonOrange,
    onPrimary = OledBlack,
    primaryContainer = SurfaceElevated,
    onPrimaryContainer = NeonOrange,
    secondary = ConnectedGreen,
    onSecondary = OledBlack,
    secondaryContainer = SurfaceElevated,
    onSecondaryContainer = ConnectedGreen,
    background = OledBlack,
    onBackground = TextPrimary,
    surface = SurfaceCard,
    onSurface = TextPrimary,
    surfaceVariant = SurfaceElevated,
    onSurfaceVariant = TextSecondary,
    outline = CardBorder,
    outlineVariant = CardBorder
)

@Composable
fun YipTheme(
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = DarkColorScheme,
        typography = Typography,
        content = content
    )
}
