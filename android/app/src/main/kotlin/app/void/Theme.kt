package app.void

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Groups
import androidx.compose.material.icons.automirrored.filled.HelpOutline
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.time.temporal.ChronoUnit
import java.util.Locale
import kotlin.math.roundToInt

/**
 * Void's look, in one place: the palette, the avatar, the badges and the round
 * buttons every screen shares — the Kotlin mirror of `ios/Void/Theme.swift`.
 *
 * Two rules from the PRD shape it. FR-UI-03: security state is words, never
 * only a colour or an icon someone has to learn — every badge here carries its
 * meaning as text, and colour only reinforces it. NFR-COMP-04: every control
 * has a spoken label, and nothing decorative is read aloud.
 */
object VoidColors {
    /** Void's violet: the accent on controls, links and our own messages. */
    val accentLight = Color(0xFF6E57F5)
    val accentDark = Color(0xFF8F78FF)

    /** The deeper end of the accent, for gradients. */
    val accentDeep = Color(0xFF4A42DB)

    val outgoing = Brush.linearGradient(listOf(Color(0xFF7D5EFC), accentDeep))

    val verified = Color(0xFF2EB36B)
    val warning = Color(0xFFFF9500)
    val danger = Color(0xFFED4249)
    val answer = Color(0xFF33C766)

    /** Behind a call: deep space, whatever the system appearance. */
    val callBackground = Brush.verticalGradient(listOf(Color(0xFF0A0A1A), Color(0xFF1F1445)))

    /** Behind the brand moments — onboarding, the security code, the lock screen. */
    fun heroBackground(dark: Boolean): Brush = if (dark) {
        Brush.verticalGradient(listOf(Color(0xFF0A0A1A), Color(0xFF1F1445)))
    } else {
        Brush.verticalGradient(listOf(Color(0xFFF5F2FF), Color(0xFFD9D1FF)))
    }

    fun heroText(dark: Boolean): Color = if (dark) Color.White else Color(0xFF1C1742)

    /**
     * Two colours for an avatar, from a contact's fingerprint: stable for the
     * contact, different between contacts. Decoration only — never something
     * to compare, which is what the security code is for.
     */
    fun avatarColors(fingerprint: ByteArray): List<Color> {
        val b = fingerprint
        val first = if (b.size > 1) ((b[0].toInt() and 0xff) shl 8 or (b[1].toInt() and 0xff)) / 65_535f else 0.7f
        val second = if (b.size > 3) (b[2].toInt() and 0xff) / 255f else 0.2f
        val hue = first
        val shifted = (hue + 0.08f + second * 0.12f) % 1f
        return listOf(
            Color.hsv(hue * 360f, 0.55f, 0.92f),
            Color.hsv(shifted * 360f, 0.75f, 0.62f),
        )
    }
}

/** Whether the screen is dark, after the user's appearance choice. */
@Composable
fun isDarkTheme(appearance: Appearance): Boolean = when (appearance) {
    Appearance.SYSTEM -> isSystemInDarkTheme()
    Appearance.LIGHT -> false
    Appearance.DARK -> true
}

@Composable
fun VoidTheme(dark: Boolean, content: @Composable () -> Unit) {
    val scheme = if (dark) {
        darkColorScheme(
            primary = VoidColors.accentDark,
            onPrimary = Color.White,
            primaryContainer = Color(0xFF2C2266),
            onPrimaryContainer = Color(0xFFE6E0FF),
            secondary = VoidColors.accentDark,
            error = VoidColors.danger,
            background = Color.Black,
            surface = Color(0xFF0E0E12),
            surfaceVariant = Color(0xFF1E1E24),
            surfaceContainer = Color(0xFF16161C),
            surfaceContainerHigh = Color(0xFF1E1E24),
            surfaceContainerHighest = Color(0xFF26262E),
        )
    } else {
        lightColorScheme(
            primary = VoidColors.accentLight,
            onPrimary = Color.White,
            primaryContainer = Color(0xFFE8E3FF),
            onPrimaryContainer = Color(0xFF221A66),
            secondary = VoidColors.accentLight,
            error = VoidColors.danger,
            background = Color(0xFFF7F7FA),
            surface = Color.White,
            surfaceVariant = Color(0xFFF0F0F5),
            surfaceContainer = Color(0xFFF3F3F7),
            surfaceContainerHigh = Color(0xFFEDEDF2),
            surfaceContainerHighest = Color(0xFFE6E6EC),
        )
    }
    CompositionLocalProvider(LocalDarkTheme provides dark) {
        MaterialTheme(colorScheme = scheme, content = content)
    }
}

/** Whether the theme in force is the dark one — the user's choice, or the system's. */
val LocalDarkTheme = staticCompositionLocalOf { false }

/** The accent for the current theme. */
val accent: Color
    @Composable get() = MaterialTheme.colorScheme.primary

/** A round avatar with the contact's initials over their colours, or their picture. */
@Composable
fun Avatar(name: String, fingerprint: ByteArray, size: Dp = 44.dp, modifier: Modifier = Modifier) {
    val picture = ProfilePictures.images[fingerprint.toHex()]
    Box(
        modifier = modifier.size(size).clip(CircleShape).clearAndSetSemantics {},
        contentAlignment = Alignment.Center,
    ) {
        if (picture != null) {
            Image(
                bitmap = picture,
                contentDescription = null,
                contentScale = ContentScale.Crop,
                modifier = Modifier.size(size),
            )
        } else {
            Box(
                modifier = Modifier.size(size).background(Brush.linearGradient(VoidColors.avatarColors(fingerprint))),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    initials(name),
                    color = Color.White,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = (size.value * 0.38f).sp,
                    maxLines = 1,
                )
            }
        }
    }
}

fun initials(name: String): String {
    val letters = name.split(" ").filter { it.isNotBlank() }.take(2).mapNotNull { it.firstOrNull()?.toString() }
    return if (letters.isEmpty()) "?" else letters.joinToString("").uppercase()
}

/** A group's avatar: its colours, and people. */
@Composable
fun GroupAvatar(id: ByteArray, size: Dp = 44.dp, modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .size(size)
            .clip(CircleShape)
            .background(Brush.linearGradient(VoidColors.avatarColors(id)))
            .clearAndSetSemantics {},
        contentAlignment = Alignment.Center,
    ) {
        Icon(Icons.Filled.Groups, contentDescription = null, tint = Color.White, modifier = Modifier.size(size * 0.5f))
    }
}

/** Security state as a word, with colour as reinforcement (FR-UI-03). */
@Composable
fun TrustBadge(trust: TrustState, compact: Boolean = true) {
    val tint = when (trust) {
        TrustState.VERIFIED -> VoidColors.verified
        TrustState.UNVERIFIED -> MaterialTheme.colorScheme.onSurfaceVariant
        TrustState.KEY_CHANGED -> VoidColors.warning
    }
    val icon = when (trust) {
        TrustState.VERIFIED -> Icons.Filled.CheckCircle
        TrustState.UNVERIFIED -> Icons.AutoMirrored.Filled.HelpOutline
        TrustState.KEY_CHANGED -> Icons.Filled.Warning
    }
    val label = if (compact) {
        when (trust) {
            TrustState.VERIFIED -> "Verified"
            TrustState.UNVERIFIED -> "Not verified"
            TrustState.KEY_CHANGED -> "Code changed"
        }
    } else {
        trust.statusLine
    }
    Row(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(tint.copy(alpha = 0.16f))
            .padding(horizontal = 7.dp, vertical = 3.dp)
            .clearAndSetSemantics { contentDescription = trust.statusLine },
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(12.dp))
        Text(label, color = tint, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
    }
}

/** "Group", or "Left" for one the user is no longer in. */
@Composable
fun GroupBadge(group: GroupSummary) {
    val tint = if (group.isActive) accent else MaterialTheme.colorScheme.onSurfaceVariant
    Text(
        if (group.isActive) "Group" else "Left",
        color = tint,
        fontSize = 11.sp,
        fontWeight = FontWeight.SemiBold,
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(tint.copy(alpha = 0.16f))
            .padding(horizontal = 7.dp, vertical = 3.dp)
            .clearAndSetSemantics { contentDescription = group.description },
    )
}

/** Void's mark: a glowing ring around the dark. */
@Composable
fun VoidMark(size: Dp = 80.dp, dark: Boolean = true) {
    val ring = listOf(
        Color(0xFF9E85FF), VoidColors.accentLight, Color(0xFF5CCCFA), VoidColors.accentLight, Color(0xFF9E85FF),
    )
    val inner = if (dark) Color.Black else Color(0xFF1A1438)
    Canvas(modifier = Modifier.size(size).semantics { }) {
        val radius = this.size.minDimension / 2
        val center = Offset(this.size.width / 2, this.size.height / 2)
        drawCircle(
            brush = Brush.radialGradient(
                colors = listOf(VoidColors.accentLight.copy(alpha = 0.55f), Color.Transparent),
                center = center,
                radius = radius * 1.6f,
            ),
            radius = radius * 1.6f,
            center = center,
        )
        val stroke = radius * 2 * 0.075f
        drawCircle(
            brush = Brush.sweepGradient(ring, center),
            radius = radius - stroke / 2,
            center = center,
            style = Stroke(width = stroke),
        )
        drawCircle(color = inner, radius = radius - stroke, center = center)
    }
}

/** Soft concentric rings that pulse outwards — a call that is ringing. */
@Composable
fun PulsingRings(color: Color = Color.White, modifier: Modifier = Modifier) {
    val transition = rememberInfiniteTransition(label = "rings")
    val phase by transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(2400, easing = LinearEasing), RepeatMode.Restart),
        label = "phase",
    )
    Canvas(modifier = modifier.clearAndSetSemantics {}) {
        val base = this.size.minDimension / 2
        for (ring in 0 until 3) {
            val t = (phase + ring / 3f) % 1f
            drawCircle(
                color = color.copy(alpha = 0.9f * (1 - t) * 0.4f),
                radius = base * (1 + t * 0.9f),
                style = Stroke(width = 1.5.dp.toPx()),
            )
        }
    }
}

/** A full-width prominent button in Void's colours. */
@Composable
fun PrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    tint: Color = accent,
    icon: ImageVector? = null,
) {
    val shape = RoundedCornerShape(16.dp)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 52.dp)
            .clip(shape)
            .background(if (enabled) tint else MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f))
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, tint = Color.White, modifier = Modifier.size(20.dp))
            Box(Modifier.size(8.dp))
        }
        Text(text, color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 17.sp)
    }
}

/** A round button for the call screens, with its label beneath. */
@Composable
fun CallControl(
    icon: ImageVector,
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    isOn: Boolean = false,
    tint: Color? = null,
    diameter: Dp = 64.dp,
    enabled: Boolean = true,
) {
    Column(
        modifier = modifier.graphicsLayer(alpha = if (enabled) 1f else 0.4f),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Box(
            modifier = Modifier
                .size(diameter)
                .clip(CircleShape)
                .background(tint ?: if (isOn) Color.White else Color.White.copy(alpha = 0.18f))
                .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
                .semantics { contentDescription = label },
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                icon,
                contentDescription = null,
                tint = if (isOn && tint == null) Color.Black else Color.White,
                modifier = Modifier.size(diameter * 0.4f),
            )
        }
        Text(
            label,
            color = Color.White.copy(alpha = 0.9f),
            fontSize = 12.sp,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.clearAndSetSemantics {},
        )
    }
}

/** A gentle scale for something pressed or appearing. */
fun Modifier.scaled(scale: Float): Modifier = graphicsLayer(scaleX = scale, scaleY = scale)

/** Dates, durations and sizes, the way the iOS app writes them. */
object Format {
    private val zone: ZoneId get() = ZoneId.systemDefault()

    private fun date(seconds: Long): LocalDate = Instant.ofEpochSecond(seconds).atZone(zone).toLocalDate()

    /** "14:05" today, "Yesterday", "Tue", or "12 Mar" further back. */
    fun listTime(seconds: Long): String {
        val day = date(seconds)
        val today = LocalDate.now(zone)
        val time = Instant.ofEpochSecond(seconds).atZone(zone)
        return when {
            day == today -> time.format(DateTimeFormatter.ofLocalizedTime(FormatStyle.SHORT))
            day == today.minusDays(1) -> "Yesterday"
            ChronoUnit.DAYS.between(day, today) < 7 -> time.format(DateTimeFormatter.ofPattern("EEE", Locale.getDefault()))
            else -> time.format(DateTimeFormatter.ofPattern("d MMM", Locale.getDefault()))
        }
    }

    /** "Today", "Yesterday", or a date, for the separators in a conversation. */
    fun dayHeading(seconds: Long): String {
        val day = date(seconds)
        val today = LocalDate.now(zone)
        return when (day) {
            today -> "Today"
            today.minusDays(1) -> "Yesterday"
            else -> day.format(DateTimeFormatter.ofLocalizedDate(FormatStyle.FULL))
        }
    }

    fun sameDay(a: Long, b: Long): Boolean = date(a) == date(b)

    /** "14:05", for a message's footer. */
    fun time(seconds: Long): String =
        Instant.ofEpochSecond(seconds).atZone(zone).format(DateTimeFormatter.ofLocalizedTime(FormatStyle.SHORT))

    /** "16 Dec 2026", for when someone was blocked. */
    fun shortDate(seconds: Long): String =
        date(seconds).format(DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM))

    /** "1:07" for a call that has run a minute and seven seconds. */
    fun duration(seconds: Long): String {
        val total = maxOf(0L, seconds)
        val hours = total / 3600
        val minutes = (total % 3600) / 60
        val secs = total % 60
        return if (hours > 0) {
            String.format(Locale.ROOT, "%d:%02d:%02d", hours, minutes, secs)
        } else {
            String.format(Locale.ROOT, "%d:%02d", minutes, secs)
        }
    }

    /** "340 KB", "1.2 MB": a file's size the way a person reads it. */
    fun size(bytes: Long): String = when {
        bytes < 1_000 -> if (bytes == 1L) "1 byte" else "$bytes bytes"
        bytes < 1_000_000 -> "${(bytes / 1_000.0).roundToInt()} KB"
        bytes < 10_000_000 -> String.format(Locale.getDefault(), "%.1f MB", bytes / 1_000_000.0)
        bytes < 1_000_000_000 -> "${(bytes / 1_000_000.0).roundToInt()} MB"
        else -> String.format(Locale.getDefault(), "%.1f GB", bytes / 1_000_000_000.0)
    }

    /** "PDF", "ZIP": what kind of file, from its name or type. */
    fun typeLabel(name: String, mime: String): String {
        val ext = name.substringAfterLast('.', "").takeIf { it.isNotEmpty() && it.length <= 5 && it != name }
        if (ext != null) return ext.uppercase(Locale.ROOT)
        return mime.substringAfter('/').substringBefore(';').uppercase(Locale.ROOT).ifBlank { "File" }
    }
}
