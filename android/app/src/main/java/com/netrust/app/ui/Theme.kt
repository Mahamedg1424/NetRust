package com.netrust.app.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

/**
 * NetRust v0.50 palette aligned 1:1 with the Desktop `ui/theme.rs` tokens:
 * deep navy surfaces, electric-blue tunnel accent, and green/amber/red status
 * tones. Both platforms share the same visual hierarchy.
 */
val NetRustBlue = Color(0xFF3B82F6)
val NetRustBlueBright = Color(0xFF60A5FA)
val NetRustGreen = Color(0xFF10B981)
val NetRustAmber = Color(0xFFFBBF24)
val NetRustOrange = Color(0xFFFBBF24)
val NetRustRed = Color(0xFFF87171)
val NetRustPurple = Color(0xFFA78BFA)
val NetRustCyan = Color(0xFF38BDF8)
val NetRustBackground = Color(0xFF0E1219)
val NetRustSurface = Color(0xFF151B24)
val NetRustSurfaceHigh = Color(0xFF1D2633)
val NetRustMuted = Color(0xFF8F9BAD)
val NetRustFaint = Color(0xFF59677B)
val NetRustBorder = Color(0xFF222B38)
val NetRustBorderSoft = Color(0xFF1A232F)
val NetRustInput = Color(0xFF0B1018)
val NetRustPillBlue = Color(0xFF1E3A5F)
val NetRustAccentLight = Color(0xFFBFDBFE)

/** 4 px spacing scale shared with Desktop `theme.rs`. */
object NetRustSpacing {
    val xs = 4.dp
    val sm = 8.dp
    val md = 12.dp
    val lg = 16.dp
    val xl = 20.dp
}

private val NetRustDarkScheme = darkColorScheme(
    primary = NetRustBlue,
    onPrimary = Color.White,
    primaryContainer = Color(0xFF1E3A5F),
    onPrimaryContainer = Color(0xFFBFDBFE),
    secondary = NetRustAmber,
    onSecondary = Color(0xFF1B1608),
    secondaryContainer = NetRustPillBlue,
    onSecondaryContainer = NetRustAccentLight,
    tertiary = NetRustCyan,
    background = NetRustBackground,
    onBackground = Color(0xFFEBF0F8),
    surface = NetRustSurface,
    onSurface = Color(0xFFEBF0F8),
    surfaceVariant = NetRustSurfaceHigh,
    onSurfaceVariant = NetRustMuted,
    outline = NetRustBorder,
    error = NetRustRed,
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
