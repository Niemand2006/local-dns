package de.localdns.app.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val BgDark = Color(0xFF070B14)
val CardDark = Color(0xFF121A2C)
val SurfaceElevated = Color(0xFF0D1321)
val AccentCyan = Color(0xFF38BDF8)
val EmeraldGreen = Color(0xFF34D399)
val RoseDanger = Color(0xFFFB7185)
val AmberWarn = Color(0xFFFBBF24)
val LocalPurple = Color(0xFFA78BFA)
val TextPrimary = Color(0xFFEDF2FB)
val TextMuted = Color(0xFF8FA3BF)

private val LocalDnsColors = darkColorScheme(
    primary = AccentCyan,
    onPrimary = BgDark,
    secondary = EmeraldGreen,
    onSecondary = BgDark,
    tertiary = LocalPurple,
    background = BgDark,
    onBackground = TextPrimary,
    surface = CardDark,
    onSurface = TextPrimary,
    surfaceVariant = SurfaceElevated,
    onSurfaceVariant = TextMuted,
    error = RoseDanger,
    onError = BgDark
)

@Composable
fun LocalDnsTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = LocalDnsColors,
        content = content
    )
}
