package com.netrust.app.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

/**
 * NetRust v0.50 palette aligned 1:1 with the Desktop `ui/mod.rs` tokens:
 * high-contrast obsidian surfaces, electric-teal tunnel accent, and
 * green/amber/red status tones. Both platforms share the same visual hierarchy.
 */
val NetRustBlue = Color(0xFF0D9488)
val NetRustBlueBright = Color(0xFF2DD4BF)
val NetRustGreen = Color(0xFF22C55E)
val NetRustAmber = Color(0xFFF59E0B)
val NetRustOrange = Color(0xFFF59E0B)
val NetRustRed = Color(0xFFF87171)
val NetRustPurple = Color(0xFFA78BFA)
val NetRustCyan = Color(0xFF38BDF8)
val NetRustBackground = Color(0xFF09090B)
val NetRustSurface = Color(0xFF141417)
val NetRustSurfaceHigh = Color(0xFF1F1F24)
val NetRustMuted = Color(0xFFA4A4AE)
val NetRustFaint = Color(0xFF70707C)
val NetRustBorder = Color(0xFF2D2D34)
val NetRustBorderSoft = Color(0xFF202026)
val NetRustInput = Color(0xFF0D0D10)
val NetRustPillBlue = Color(0xFF134E4A)
val NetRustAccentLight = Color(0xFF99F6E4)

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
    primaryContainer = Color(0xFF134E4A),
    onPrimaryContainer = Color(0xFF99F6E4),
    secondary = NetRustAmber,
    onSecondary = Color(0xFF1B1608),
    secondaryContainer = NetRustPillBlue,
    onSecondaryContainer = NetRustAccentLight,
    tertiary = NetRustCyan,
    background = NetRustBackground,
    onBackground = Color(0xFFF6F6F8),
    surface = NetRustSurface,
    onSurface = Color(0xFFF6F6F8),
    surfaceVariant = NetRustSurfaceHigh,
    onSurfaceVariant = NetRustMuted,
    outline = NetRustBorder,
    error = NetRustRed,
)

/**
 * The app is dark-only by design: the home glow and status colours are tuned
 * for the obsidian background. A light theme would wash out the power control.
 */
@Composable
fun NetRustTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = NetRustDarkScheme,
        typography = Typography(),
        content = content,
    )
}
