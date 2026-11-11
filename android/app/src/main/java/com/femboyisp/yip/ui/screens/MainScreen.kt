package com.femboyisp.yip.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBars
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BarChart
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import com.femboyisp.yip.ui.theme.CardBorder
import com.femboyisp.yip.ui.theme.NeonOrange
import com.femboyisp.yip.ui.theme.OledBlack
import com.femboyisp.yip.ui.theme.TextPrimary
import com.femboyisp.yip.ui.theme.TextSecondary

enum class Screen(
    val route: String,
    val title: String,
    val icon: ImageVector
) {
    Tunnel(route = "tunnel", title = "Tunnel", icon = Icons.Filled.VpnKey),
    Peers(route = "peers", title = "Peers", icon = Icons.Filled.Hub),
    Stats(route = "stats", title = "Stats", icon = Icons.Filled.BarChart),
    Settings(route = "settings", title = "Settings", icon = Icons.Filled.Settings)
}

@Composable
fun MainScreen() {
    var selectedScreen by rememberSaveable { mutableStateOf(Screen.Tunnel) }

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        containerColor = OledBlack,
        contentWindowInsets = WindowInsets.statusBars,
        bottomBar = {
            NavigationBar(
                modifier = Modifier
                    .fillMaxWidth()
                    .border(width = 1.dp, color = CardBorder),
                containerColor = OledBlack,
                windowInsets = WindowInsets.navigationBars
            ) {
                Screen.entries.forEach { screen ->
                    val selected = selectedScreen == screen
                    NavigationBarItem(
                        selected = selected,
                        onClick = { selectedScreen = screen },
                        icon = {
                            Icon(
                                imageVector = screen.icon,
                                contentDescription = screen.title
                            )
                        },
                        label = {
                            Text(
                                text = screen.title,
                                style = MaterialTheme.typography.labelMedium
                            )
                        },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = NeonOrange,
                            selectedTextColor = NeonOrange,
                            indicatorColor = OledBlack,
                            unselectedIconColor = TextSecondary,
                            unselectedTextColor = TextSecondary
                        )
                    )
                }
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .background(OledBlack)
        ) {
            when (selectedScreen) {
                Screen.Tunnel -> TunnelScreen()
                Screen.Peers -> PeersScreen()
                Screen.Stats -> StatsScreen()
                Screen.Settings -> SettingsScreen()
            }
        }
    }
}

@Composable
fun TunnelScreen() {
    ScreenPlaceholder(Screen.Tunnel)
}

@Composable
fun PeersScreen() {
    ScreenPlaceholder(Screen.Peers)
}

@Composable
fun StatsScreen() {
    ScreenPlaceholder(Screen.Stats)
}

@Composable
fun SettingsScreen() {
    ScreenPlaceholder(Screen.Settings)
}

@Composable
private fun ScreenPlaceholder(screen: Screen) {
    Box(
        modifier = Modifier.fillMaxSize(),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = screen.title,
            style = MaterialTheme.typography.headlineMedium,
            color = TextPrimary
        )
    }
}
