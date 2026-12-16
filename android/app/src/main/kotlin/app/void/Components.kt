package app.void

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.view.WindowManager
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsBottomHeight
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import java.io.File

// --- screens over screens -----------------------------------------------------------

/**
 * A screen over the main ones: what iOS pushes onto a navigation stack or
 * presents as a sheet. Drawn in the activity's own window, so FLAG_SECURE
 * covers it, and kept composed while something is over it, so what was typed
 * there survives.
 */
sealed class Route {
    /** Called once it is closed, whichever way. */
    open fun dismissed() {}

    data class ContactDetails(val key: String) : Route()
    data class Verification(val key: String) : Route()
    data class GroupDetails(val key: String) : Route()
    data class AddMembers(val key: String) : Route()
    data object NewGroup : Route()
    class ViewImage(val attachment: AttachmentInfo) : Route()
    class PlayVideo(val attachment: AttachmentInfo) : Route()
    class ViewFile(val attachment: AttachmentInfo) : Route()

    /** What the user is about to send; its copy is removed unless it was sent. */
    class SendFile(val file: OutgoingFile, val isPhoto: Boolean, val key: String) : Route() {
        var sent = false
        override fun dismissed() {
            if (!sent) TempFiles.remove(file.file)
        }
    }

    data object KeyStorage : Route()
    data object AppLock : Route()
    data class PinSetup(val changingDuress: Boolean) : Route()
    data object Retention : Route()
    data object RecoveryFile : Route()
    data object Blocked : Route()
    data object NotificationSettings : Route()
    data object Protections : Route()
}

/** The screens open over the main ones, newest last. */
class Navigator {
    val stack = mutableStateListOf<Route>()

    fun push(route: Route) {
        stack.add(route)
    }

    fun pop() {
        stack.removeLastOrNull()?.dismissed()
    }

    /** Close [route] — this one, not one equal to it — and anything over it. */
    fun close(route: Route) {
        val index = stack.indexOfFirst { it === route }
        if (index < 0) return
        while (stack.size > index) pop()
    }

    fun clear() {
        while (stack.isNotEmpty()) pop()
    }
}

val LocalNavigator = staticCompositionLocalOf<Navigator> { error("No navigator") }

/**
 * A full screen with a bar across the top: a back arrow, or a word when
 * closing it means something ("Cancel", "Done").
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VoidScreen(
    title: String,
    onBack: (() -> Unit)?,
    modifier: Modifier = Modifier,
    backLabel: String? = null,
    background: Color = MaterialTheme.colorScheme.background,
    actions: @Composable RowScope.() -> Unit = {},
    content: @Composable ColumnScope.() -> Unit,
) {
    Surface(modifier = modifier.fillMaxSize(), color = background) {
        Column(Modifier.fillMaxSize()) {
            CenterAlignedTopAppBar(
                title = {
                    Text(title, maxLines = 1, overflow = TextOverflow.Ellipsis, fontWeight = FontWeight.SemiBold, fontSize = 17.sp)
                },
                navigationIcon = {
                    if (onBack != null) {
                        if (backLabel == null) {
                            IconButton(onClick = onBack, modifier = Modifier.testTag("backButton")) {
                                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                            }
                        } else {
                            TextButton(onClick = onBack, modifier = Modifier.testTag("closeButton")) { Text(backLabel) }
                        }
                    }
                },
                actions = actions,
                colors = TopAppBarDefaults.centerAlignedTopAppBarColors(containerColor = background),
            )
            content()
        }
    }
}

/** A [VoidScreen] whose content scrolls, laid out as sections, with room for the keyboard. */
@Composable
fun FormScreen(
    title: String,
    onBack: (() -> Unit)?,
    backLabel: String? = null,
    actions: @Composable RowScope.() -> Unit = {},
    /** Leave room for the system's navigation bar — not over a tab bar, which does that itself. */
    bottomInset: Boolean = true,
    content: @Composable ColumnScope.() -> Unit,
) {
    VoidScreen(title = title, onBack = onBack, backLabel = backLabel, actions = actions) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(22.dp),
        ) {
            Spacer(Modifier.size(2.dp))
            content()
            if (bottomInset) Spacer(Modifier.windowInsetsBottomHeight(WindowInsets.navigationBars))
            Spacer(Modifier.size(12.dp))
        }
    }
}

/** A group of rows on a card, with a heading above and an explanation below — iOS's form section. */
@Composable
fun FormSection(
    header: String? = null,
    footer: String? = null,
    modifier: Modifier = Modifier,
    card: Boolean = true,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(7.dp)) {
        if (header != null) {
            Text(
                header.uppercase(),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 14.dp),
            )
        }
        if (card) {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(content = content)
            }
        } else {
            Column(content = content)
        }
        if (footer != null) {
            FormFooter(footer)
        }
    }
}

@Composable
fun FormFooter(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(horizontal = 14.dp),
    )
}

/** A thin line between two rows of a section. */
@Composable
fun RowDivider() {
    HorizontalDivider(
        modifier = Modifier.padding(start = 16.dp),
        color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f),
    )
}

/** A row of a section: an icon, a title, maybe a line under it, and what it is set to. */
@Composable
fun FormRow(
    title: String,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    iconTint: Color = accent,
    subtitle: String? = null,
    value: String? = null,
    titleColor: Color = MaterialTheme.colorScheme.onSurface,
    enabled: Boolean = true,
    chevron: Boolean = false,
    onClick: (() -> Unit)? = null,
    leading: @Composable (() -> Unit)? = null,
    trailing: @Composable (() -> Unit)? = null,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 52.dp)
            .then(
                if (onClick != null) Modifier.clickable(enabled = enabled, role = Role.Button, onClick = onClick) else Modifier,
            )
            .padding(horizontal = 16.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        if (icon != null) {
            Icon(
                icon,
                contentDescription = null,
                tint = if (enabled) iconTint else iconTint.copy(alpha = 0.4f),
                modifier = Modifier.size(22.dp),
            )
        }
        leading?.invoke()
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                title,
                color = if (enabled) titleColor else titleColor.copy(alpha = 0.4f),
                style = MaterialTheme.typography.bodyLarge,
            )
            if (subtitle != null) {
                Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        if (value != null) {
            Text(
                value,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(start = 4.dp),
            )
        }
        trailing?.invoke()
        if (chevron) {
            Text("›", fontSize = 22.sp, color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f))
        }
    }
}

/** A row that is a button, in the accent or — for something that destroys — red. */
@Composable
fun ButtonRow(
    title: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    destructive: Boolean = false,
    enabled: Boolean = true,
    icon: ImageVector? = null,
) {
    FormRow(
        title = title,
        modifier = modifier,
        icon = icon,
        iconTint = if (destructive) VoidColors.danger else accent,
        titleColor = if (destructive) VoidColors.danger else accent,
        enabled = enabled,
        onClick = onClick,
    )
}

@Composable
fun ToggleRow(
    title: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    FormRow(
        title = title,
        modifier = modifier,
        enabled = enabled,
        onClick = { onCheckedChange(!checked) },
        trailing = {
            Switch(
                checked = checked,
                onCheckedChange = onCheckedChange,
                enabled = enabled,
                colors = SwitchDefaults.colors(checkedTrackColor = accent),
            )
        },
    )
}

/** One choice of several: a row with a tick when it is the one chosen. */
@Composable
fun ChoiceRow(title: String, selected: Boolean, onClick: () -> Unit, modifier: Modifier = Modifier) {
    FormRow(
        title = title,
        modifier = modifier,
        onClick = onClick,
        trailing = {
            if (selected) Icon(Icons.Filled.Check, contentDescription = "Chosen", tint = accent, modifier = Modifier.size(20.dp))
        },
    )
}

/** A row that opens a menu of choices: iOS's menu picker. */
@Composable
fun <T> MenuPickerRow(
    title: String,
    options: List<T>,
    selected: T,
    label: (T) -> String,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
) {
    var open by remember { mutableStateOf(false) }
    Box(modifier) {
        FormRow(
            title = title,
            icon = icon,
            value = label(selected),
            onClick = { open = true },
            trailing = {
                Icon(
                    Icons.Filled.KeyboardArrowDown,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(18.dp),
                )
            },
        )
        // Anchored at the row's trailing edge, under the value it changes, as iOS shows it.
        Box(Modifier.align(Alignment.BottomEnd).padding(end = 16.dp)) {
            DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
                for (option in options) {
                    DropdownMenuItem(
                        text = { Text(label(option)) },
                        onClick = {
                            open = false
                            onSelect(option)
                        },
                        trailingIcon = {
                            if (option == selected) Icon(Icons.Filled.Check, contentDescription = null, tint = accent)
                        },
                    )
                }
            }
        }
    }
}

/** A text field in Void's style: filled, rounded, no underline. */
@Composable
fun VoidTextField(
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier,
    singleLine: Boolean = true,
    maxLines: Int = if (singleLine) 1 else 6,
    password: Boolean = false,
    keyboardType: KeyboardType = KeyboardType.Text,
    enabled: Boolean = true,
    monospace: Boolean = false,
    inCard: Boolean = false,
) {
    TextField(
        value = value,
        onValueChange = onValueChange,
        placeholder = { Text(placeholder) },
        singleLine = singleLine,
        maxLines = maxLines,
        enabled = enabled,
        visualTransformation = if (password) PasswordVisualTransformation() else VisualTransformation.None,
        keyboardOptions = KeyboardOptions(
            keyboardType = if (password && keyboardType == KeyboardType.Text) KeyboardType.Password else keyboardType,
            autoCorrectEnabled = !password && !monospace,
        ),
        textStyle = if (monospace) {
            MaterialTheme.typography.bodyMedium.copy(fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace)
        } else {
            MaterialTheme.typography.bodyLarge
        },
        shape = RoundedCornerShape(if (inCard) 0.dp else 14.dp),
        colors = TextFieldDefaults.colors(
            focusedIndicatorColor = Color.Transparent,
            unfocusedIndicatorColor = Color.Transparent,
            disabledIndicatorColor = Color.Transparent,
            focusedContainerColor = if (inCard) Color.Transparent else MaterialTheme.colorScheme.surfaceContainerHigh,
            unfocusedContainerColor = if (inCard) Color.Transparent else MaterialTheme.colorScheme.surfaceContainerHigh,
            disabledContainerColor = if (inCard) Color.Transparent else MaterialTheme.colorScheme.surfaceContainerHigh,
        ),
        modifier = modifier.fillMaxWidth(),
    )
}

/** A choice of several things to do, the destructive ones in red: iOS's confirmation dialog. */
class DialogChoice(val label: String, val destructive: Boolean = false, val action: () -> Unit)

@Composable
fun ChoiceDialog(
    title: String,
    message: String,
    choices: List<DialogChoice>,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(message, style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.size(10.dp))
                for (choice in choices) {
                    TextButton(
                        onClick = {
                            onDismiss()
                            choice.action()
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            choice.label,
                            color = if (choice.destructive) VoidColors.danger else accent,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

/** A round icon in a tinted circle, at the head of a screen. */
@Composable
fun HeroIcon(icon: ImageVector, tint: Color = accent, size: Int = 96) {
    Box(
        modifier = Modifier
            .size(size.dp)
            .background(tint.copy(alpha = 0.13f), shape = RoundedCornerShape(50)),
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size((size * 0.45f).dp))
    }
}

/** A small capsule label. */
@Composable
fun Pill(text: String, tint: Color) {
    Text(
        text,
        color = tint,
        fontSize = 11.sp,
        fontWeight = FontWeight.SemiBold,
        modifier = Modifier
            .background(tint.copy(alpha = 0.16f), RoundedCornerShape(50))
            .padding(horizontal = 7.dp, vertical = 3.dp),
    )
}

/** Keeps the screen awake while this is shown: adding a contact takes a minute of both phones staying on. */
@Composable
fun KeepScreenOn() {
    val context = LocalContext.current
    DisposableEffect(Unit) {
        val window = (context as? Activity)?.window
        window?.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        onDispose { window?.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON) }
    }
}

/** Horizontal room. */
@Composable
fun RowScope.Gap(width: Int) = Spacer(Modifier.width(width.dp))

// --- handing files to other apps ---------------------------------------------------------

/** Handing a plain copy of a file to another app, through Void's file provider. */
object FileHandoff {
    private fun uri(context: Context, file: File) =
        FileProvider.getUriForFile(context, "${context.packageName}.files", file)

    /** Open [file] in whichever app the user picks. False if nothing on this phone opens it. */
    fun open(context: Context, file: File, mime: String): Boolean {
        val intent = Intent(Intent.ACTION_VIEW)
            .setDataAndType(uri(context, file), mime.ifBlank { "application/octet-stream" })
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        return try {
            context.startActivity(Intent.createChooser(intent, null))
            true
        } catch (e: ActivityNotFoundException) {
            false
        }
    }

    /** The share sheet, for [file]. */
    fun share(context: Context, file: File, mime: String) {
        val intent = Intent(Intent.ACTION_SEND)
            .setType(mime.ifBlank { "application/octet-stream" })
            .putExtra(Intent.EXTRA_STREAM, uri(context, file))
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        runCatching { context.startActivity(Intent.createChooser(intent, null)) }
    }

    /** The share sheet, for some text. */
    fun shareText(context: Context, text: String) {
        val intent = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text)
        runCatching { context.startActivity(Intent.createChooser(intent, null)) }
    }

    /** A content URI another app — the camera — may write [file] through. */
    fun writableUri(context: Context, file: File) = uri(context, file)
}

/** Padding that leaves room for nothing in particular — named for readability at call sites. */
val NoPadding = PaddingValues(0.dp)
