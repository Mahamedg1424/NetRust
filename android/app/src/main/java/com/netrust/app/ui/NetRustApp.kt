package com.netrust.app.ui

import androidx.compose.animation.Crossfade
import androidx.compose.animation.core.tween
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.List
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private data class Tab(val label: String, val icon: androidx.compose.ui.graphics.vector.ImageVector)

private val tabs = listOf(
    Tab("Home", Icons.Default.Home),
    Tab("Profiles", Icons.Default.List),
    Tab("Nodes", Icons.Default.Star),
    Tab("Routing", Icons.Default.Build),
    Tab("Logs", Icons.Default.Info),
    Tab("Settings", Icons.Default.Settings),
)

/** App shell: six tabs over the dark NetRust theme. */
@Composable
fun NetRustApp(snapshot: VpnSnapshot, onToggle: () -> Unit, onConnectFreeNode: () -> Unit) {
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }
    val context = LocalContext.current
    val incomingFile by NetRustState.incomingProfileFile.collectAsState()
    LaunchedEffect(incomingFile) {
        if (incomingFile != null) selectedTab = 1
    }

    // Warm the JNA/UniFFI bridge off the main thread after the first frame so
    // the first connect tap does not pay the native library load. The silent
    // update check runs only after that bridge is ready.
    LaunchedEffect(Unit) {
        withContext(Dispatchers.IO) {
            runEngineIo { 0 }?.onFailure {
                NetRustState.log("warn", "ENGINE", describeThrowable(it))
            }
            UpdateManager.ensureAutoCheck(context)
        }
    }

    // The UI is English-only: pin the layout direction so punctuation,
    // navigation order, and labels never mirror on an Arabic-locale device.
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
        Scaffold(
            containerColor = MaterialTheme.colorScheme.background,
            bottomBar = {
                NavigationBar(containerColor = NetRustSurface, tonalElevation = 0.dp) {
                    tabs.forEachIndexed { index, tab ->
                        NavigationBarItem(
                            selected = selectedTab == index,
                            onClick = { selectedTab = index },
                            icon = { Icon(tab.icon, contentDescription = tab.label) },
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = NetRustAccentLight,
                                selectedTextColor = NetRustAccentLight,
                                indicatorColor = NetRustPillBlue,
                                unselectedIconColor = NetRustMuted,
                                unselectedTextColor = NetRustMuted,
                            ),
                            label = {
                                Text(
                                    tab.label,
                                    fontSize = 10.sp,
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            },
                        )
                    }
                }
            },
        ) { innerPadding ->
            Column(
                Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                UpdateBanner()
                Box(
                    Modifier
                        .fillMaxWidth()
                        .weight(1f),
                ) {
                    val motion = motionDurationMs(context, 180)
                    Crossfade(
                        targetState = selectedTab,
                        animationSpec = tween(durationMillis = motion),
                        label = "tabTransition",
                    ) { tab ->
                        when (tab) {
                            0 -> HomeScreen(
                                snapshot = snapshot,
                                onToggle = onToggle,
                                onOpenProfiles = { selectedTab = 1 },
                            )
                            1 -> ProfilesScreen(
                                pendingFile = incomingFile,
                                onFileConsumed = { NetRustState.consumeProfileFile() },
                            )
                            2 -> FreeNodesScreen(active = snapshot.active, onConnect = onConnectFreeNode)
                            3 -> RoutingScreen()
                            4 -> LogsScreen()
                            else -> SettingsScreen()
                        }
                    }
                }
            }
        }
        UpdateDialog()
    }
}
