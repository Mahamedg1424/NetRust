package com.netrust.app.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

/** NetRust brand palette: electric blue for the tunnel, amber for warnings. */
val NetRustBlue = Color(0xFF1E88E5)
val NetRustGreen = Color(0xFF43A047)
val NetRustOrange = Color(0xFFF57C00)
val NetRustBackground = Color(0xFF0B1220)
val NetRustSurface = Color(0xFF111A2B)
val NetRustSurfaceHigh = Color(0xFF18233A)
val NetRustMuted = Color(0xFF8FA3BF)
val NetRustPillBlue = Color(0xFF16304D)
val NetRustAccentLight = Color(0xFF9AD2FF)

private val NetRustDarkScheme = darkColorScheme(
    primary = NetRustBlue,
    onPrimary = Color.White,
    primaryContainer = Color(0xFF0D2C4C),
    onPrimaryContainer = Color(0xFFBBDDFF),
    secondary = NetRustOrange,
    onSecondary = Color.Black,
    secondaryContainer = NetRustPillBlue,
    onSecondaryContainer = NetRustAccentLight,
    tertiary = Color(0xFF64B5F6),
    background = NetRustBackground,
    onBackground = Color(0xFFE7EEF9),
    surface = NetRustSurface,
    onSurface = Color(0xFFE7EEF9),
    surfaceVariant = NetRustSurfaceHigh,
    onSurfaceVariant = NetRustMuted,
    outline = Color(0xFF2A3A56),
    error = Color(0xFFFF6E6E),
)

/**
 * The app is dark-only by design: the home glow and status colours are tuned
 * for the navy background. A light theme would wash out the power control.
 */
@Composable
fun NetRustTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = NetRustDarkScheme,
        typography = Typography(),
        content = content,
    )
}
