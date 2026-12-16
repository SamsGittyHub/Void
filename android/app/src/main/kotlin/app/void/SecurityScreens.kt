package app.void

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Backup
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.CloudOff
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.GppGood
import androidx.compose.material.icons.filled.GppMaybe
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.NotificationsActive
import androidx.compose.material.icons.filled.PanTool
import androidx.compose.material.icons.filled.Photo
import androidx.compose.material.icons.filled.PhotoCamera
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/*
 * The Security tab and the screens under it — the Kotlin mirror of
 * `ios/Void/SecuritySettingsViews.swift`, where PRD non-negotiable #8 applies:
 * "No dark patterns on security choices. Push, retention, and duress settings
 * are presented honestly, with the costs of each option stated."
 *
 * - FR-STOR-04: retention options are ordered shortest first, so the most
 *   protective option is where the thumb lands.
 * - FR-UI-04: duress setup requires typing a confirmation phrase.
 * - Every option states its cost, not just its benefit.
 */

/** iOS's settings glyph: a white symbol on a rounded square of colour. */
@Composable
fun SettingsIcon(icon: ImageVector, tint: Color) {
    Box(
        modifier = Modifier
            .size(32.dp)
            .background(tint, RoundedCornerShape(9.dp)),
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, contentDescription = null, tint = Color.White, modifier = Modifier.size(18.dp))
    }
}

/** A row of the Security tab: its glyph, what it is, and what it is set to. */
@Composable
private fun SettingsRow(
    icon: ImageVector,
    tint: Color,
    title: String,
    detail: String?,
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
) {
    FormRow(
        title = title,
        subtitle = detail,
        modifier = modifier,
        chevron = onClick != null,
        onClick = onClick,
        leading = { SettingsIcon(icon, tint) },
    )
}

private val VaultBacking.shortLabel: String
    get() = when (this) {
        VaultBacking.STRONG_BOX -> "StrongBox chip"
        VaultBacking.TEE -> "Secure hardware"
        VaultBacking.SOFTWARE -> "Software only"
    }

// --- The Security tab ------------------------------------------------------------------------

/**
 * Everything about how this phone is protected, in one place: your own
 * security code, how your keys are held, how Void reaches the network, and —
 * FR-UI-05 — the "what Void does and does not protect" screen, reachable from
 * here and not only during onboarding.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecurityHomeScreen(state: AppState) {
    val nav = LocalNavigator.current
    val prefs = state.prefs
    FormScreen(title = "Security", onBack = null, bottomInset = false) {
        ProfileSection(state)
        SecurityCodeHero(state)

        FormSection(
            header = "This phone",
            footer = "Void reaches the network only through Tor. If Tor is down, messages wait on this phone; " +
                "there is no other way out.",
        ) {
            SettingsRow(
                icon = if (state.backing.isHardwareBacked) Icons.Filled.GppGood else Icons.Filled.GppMaybe,
                tint = if (state.backing.isHardwareBacked) VoidColors.verified else VoidColors.warning,
                title = "Key storage",
                detail = state.backing.shortLabel,
                onClick = { nav.push(Route.KeyStorage) },
            )
            RowDivider()
            SettingsRow(
                icon = if (state.isOffline) Icons.Filled.CloudOff else Icons.Filled.Language,
                tint = if (state.isOffline) VoidColors.warning else VoidColors.verified,
                title = "Connection",
                detail = if (state.isOffline) "Not connected — nothing is sent" else "Connected over Tor",
                modifier = Modifier.testTag("securityConnectionRow"),
            )
        }

        FormSection(header = "Protections") {
            SettingsRow(
                icon = Icons.Filled.Lock,
                tint = accent,
                title = "App lock",
                detail = if (state.pinState.hasPin) {
                    if (state.pinState.hasDuressPin) "PIN and duress PIN" else "PIN"
                } else {
                    prefs.relockAfter.label
                },
                onClick = { nav.push(Route.AppLock) },
                modifier = Modifier.testTag("appLockRow"),
            )
            RowDivider()
            SettingsRow(
                icon = Icons.Filled.History,
                tint = accent,
                title = "Message history",
                detail = if (state.retention == RetentionPolicy.FOREVER) {
                    "Kept until you delete them"
                } else {
                    "Kept for ${state.retention.label}"
                },
                onClick = { nav.push(Route.Retention) },
                modifier = Modifier.testTag("messageHistoryRow"),
            )
            RowDivider()
            SettingsRow(
                icon = Icons.Filled.Backup,
                tint = accent,
                title = "Recovery file",
                detail = null,
                onClick = { nav.push(Route.RecoveryFile) },
                modifier = Modifier.testTag("recoveryFileRow"),
            )
            RowDivider()
            SettingsRow(
                icon = Icons.Filled.PanTool,
                tint = VoidColors.warning,
                title = "Blocked",
                detail = if (state.blockedContacts.isEmpty()) "Nobody" else "${state.blockedContacts.size}",
                onClick = { nav.push(Route.Blocked) },
                modifier = Modifier.testTag("blockedRow"),
            )
        }

        FormSection {
            SettingsRow(
                icon = Icons.Filled.VerifiedUser,
                tint = accent,
                title = "What Void protects, and what it doesn't",
                detail = null,
                onClick = { nav.push(Route.Protections) },
                modifier = Modifier.testTag("protectionsRow"),
            )
        }

        FormSection(
            header = "Privacy",
            footer = "With read receipts on, your contacts see when you've read their messages, and you see " +
                "when they've read yours. Turn them off and neither happens; they still see that a message " +
                "arrived. Screenshots and screen recordings of Void come out blank.",
        ) {
            ToggleRow(
                title = "Read receipts",
                checked = state.readReceipts,
                onCheckedChange = { state.setReadReceipts(it) },
                modifier = Modifier.testTag("readReceiptsToggle"),
            )
            RowDivider()
            SettingsRow(
                icon = Icons.Filled.VisibilityOff,
                tint = VoidColors.verified,
                title = "Screenshots and recording",
                detail = "Blocked",
                modifier = Modifier.testTag("screenShieldRow"),
            )
        }

        FormSection {
            SettingsRow(
                icon = Icons.Filled.NotificationsActive,
                tint = accent,
                title = "Notifications",
                detail = prefs.notificationContent.label,
                onClick = { nav.push(Route.NotificationSettings) },
                modifier = Modifier.testTag("notificationSettingsRow"),
            )
        }

        FormSection(header = "Appearance", card = false) {
            SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth().testTag("appearancePicker")) {
                Appearance.entries.forEachIndexed { index, option ->
                    SegmentedButton(
                        selected = prefs.appearance == option,
                        onClick = { prefs.updateAppearance(option) },
                        shape = SegmentedButtonDefaults.itemShape(index, Appearance.entries.size),
                        colors = SegmentedButtonDefaults.colors(
                            activeContainerColor = accent.copy(alpha = 0.18f),
                            activeContentColor = MaterialTheme.colorScheme.onSurface,
                        ),
                    ) { Text(option.label) }
                }
            }
        }

        FormSection(header = "About") {
            FormRow(title = "Protocol", value = "v${VoidCore.protocolVersion()}")
            RowDivider()
            FormRow(title = "Record size", value = "${VoidCore.recordSize()} bytes")
            RowDivider()
            Column(
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Text("Protocol identifier", style = MaterialTheme.typography.bodyLarge)
                SelectionContainer {
                    Text(
                        VoidCore.protocolId(),
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

/** This user's own security code, on deep space. */
@Composable
private fun SecurityCodeHero(state: AppState) {
    val dark = LocalDarkTheme.current
    val text = VoidColors.heroText(dark)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(VoidColors.heroBackground(dark), RoundedCornerShape(22.dp))
            .padding(horizontal = 20.dp, vertical = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Spacer(Modifier.height(10.dp))
        VoidMark(size = 64.dp, dark = dark)
        Text("Your security code", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, color = text)
        SelectionContainer {
            Text(
                state.fingerprintWords,
                style = MaterialTheme.typography.bodyLarge.copy(fontFamily = FontFamily.Monospace),
                fontWeight = FontWeight.Medium,
                color = text.copy(alpha = 0.9f),
                textAlign = TextAlign.Center,
                modifier = Modifier
                    .semantics { contentDescription = spelledOut(state.fingerprintWords) }
                    .testTag("ownSecurityCode"),
            )
        }
        Text(
            "Read this to someone when you compare codes in person. It is yours alone.",
            style = MaterialTheme.typography.bodySmall,
            color = text.copy(alpha = 0.65f),
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(4.dp))
    }
}

/** The photo contacts see next to this user's name (D-042). */
@Composable
private fun ProfileSection(state: AppState) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val hasPicture = ProfilePictures.images[state.ownFingerprint.toHex()] != null
    var captureFile by remember { mutableStateOf<File?>(null) }

    fun use(read: () -> ByteArray?) {
        scope.launch {
            val bytes = withContext(Dispatchers.IO) { runCatching(read).getOrNull() }
            if (bytes == null || bytes.isEmpty()) {
                state.lastError = "That photo couldn't be read."
            } else {
                state.setProfilePicture(bytes)
            }
        }
    }

    val pick = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        if (uri != null) use { context.contentResolver.openInputStream(uri)?.use { it.readBytes() } }
    }
    val take = rememberLauncherForActivityResult(ActivityResultContracts.TakePicture()) { saved ->
        val taken = captureFile ?: return@rememberLauncherForActivityResult
        captureFile = null
        if (!saved || taken.length() == 0L) {
            TempFiles.remove(taken)
        } else {
            // Re-encoded from its pixels alone; the camera's file goes straight after.
            use { taken.readBytes().also { TempFiles.remove(taken) } }
        }
    }

    fun launchCamera() {
        val file = TempFiles.path(context, "camera.jpg")
        captureFile = file
        state.expectSystemUi()
        try {
            take.launch(FileHandoff.writableUri(context, file))
        } catch (e: Exception) {
            captureFile = null
            TempFiles.remove(file)
            state.lastError = "This phone has no camera app Void can use."
        }
    }

    val cameraPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) launchCamera() else state.lastError = "Void needs the camera for that. You can allow it in Settings."
    }

    FormSection(
        header = "Profile",
        footer = "Your photo goes only to your contacts, encrypted like a message. The relay holds it sealed " +
            "for up to a week; a contact who is away longer keeps your old one until you change it again.",
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Box(contentAlignment = Alignment.Center) {
                Avatar(name = state.inviteName.ifBlank { "Me" }, fingerprint = state.ownFingerprint, size = 64.dp)
                if (state.updatingProfilePicture) {
                    Box(
                        modifier = Modifier.size(64.dp).background(Color.Black.copy(alpha = 0.45f), CircleShape),
                        contentAlignment = Alignment.Center,
                    ) {
                        CircularProgressIndicator(color = Color.White, strokeWidth = 2.dp, modifier = Modifier.size(24.dp))
                    }
                }
            }
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Profile photo", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Text(
                    when {
                        state.updatingProfilePicture -> "Sending it to your contacts…"
                        hasPicture -> "Your contacts see this next to your name."
                        else -> "Add a photo your contacts see next to your name."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.testTag("profilePhotoStatus"),
                )
            }
        }
        RowDivider()
        ButtonRow(
            title = if (hasPicture) "Choose another photo" else "Choose a photo",
            icon = Icons.Filled.Photo,
            enabled = !state.updatingProfilePicture,
            modifier = Modifier.testTag("chooseProfilePhoto"),
            onClick = {
                state.expectSystemUi()
                pick.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))
            },
        )
        if (context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)) {
            RowDivider()
            ButtonRow(
                title = "Take a photo",
                icon = Icons.Filled.PhotoCamera,
                enabled = !state.updatingProfilePicture,
                onClick = {
                    if (ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                        PackageManager.PERMISSION_GRANTED
                    ) {
                        launchCamera()
                    } else {
                        state.expectSystemUi()
                        cameraPermission.launch(Manifest.permission.CAMERA)
                    }
                },
            )
        }
        if (hasPicture) {
            RowDivider()
            ButtonRow(
                title = "Remove photo",
                icon = Icons.Filled.Delete,
                destructive = true,
                enabled = !state.updatingProfilePicture,
                onClick = { state.removeProfilePicture() },
            )
        }
    }
}

// --- Key storage (NFR-COMP-02) ------------------------------------------------------------------

@Composable
fun KeyStorageScreen(state: AppState, onBack: () -> Unit) {
    val hardware = state.backing.isHardwareBacked
    FormScreen(title = "Key storage", onBack = onBack) {
        FormSection(
            header = "How your keys are protected",
            // FR-ID-02a, made user-facing. The honest claim is "not
            // extractable from a locked device", not "never in memory".
            footer = "Your keys cannot be copied off a locked phone. While Void is unlocked and in use, they " +
                "are in the phone's memory like any other app's data — which is why a phone taken while " +
                "unlocked, or one with spyware on it, is outside what Void can protect.",
        ) {
            FormRow(
                title = state.backing.userDescription,
                icon = if (hardware) Icons.Filled.GppGood else Icons.Filled.GppMaybe,
                iconTint = if (hardware) VoidColors.verified else VoidColors.warning,
            )
        }
    }
}

// --- Retention (FR-STOR-04) -------------------------------------------------------------------------

@Composable
fun RetentionScreen(state: AppState, onBack: () -> Unit) {
    FormScreen(title = "Message history", onBack = onBack) {
        FormSection(
            header = "Delete messages after",
            footer = "The strongest protection against someone forcing you to unlock your phone is not having " +
                "the messages on it.",
        ) {
            RetentionPolicy.ordered.forEachIndexed { index, option ->
                if (index > 0) RowDivider()
                val selected = state.retention == option
                FormRow(
                    title = option.label,
                    subtitle = option.consequence,
                    onClick = { state.setRetention(option) },
                    modifier = Modifier
                        .testTag("retention-${option.code}")
                        .semantics { if (selected) contentDescription = "${option.label}, chosen" },
                    trailing = {
                        if (selected) {
                            Icon(
                                Icons.Filled.Check,
                                contentDescription = null,
                                tint = accent,
                                modifier = Modifier.size(20.dp),
                            )
                        }
                    },
                )
            }
        }
        FormSection {
            Text(
                "Shortening this applies to messages you already have: any older than the new limit are " +
                    "deleted straight away. Lengthening it does not bring back messages that were already " +
                    "deleted, and does not extend ones that are already counting down. A chat's " +
                    "disappearing-messages timer, if shorter, still applies.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(16.dp),
            )
        }
    }
}

// --- Notifications, as they are (FR-NOTIF-06) ---------------------------------------------------------

/**
 * Whether Void may notify, and what a notification says. Void makes its
 * notifications itself, so they can only come while it runs — and the screen
 * says that plainly rather than letting a user find out by missing a message.
 */
@Composable
fun NotificationSettingsScreen(state: AppState, onBack: () -> Unit) {
    val context = LocalContext.current
    val prefs = state.prefs
    // Re-read whenever Void comes back to the front: the switch lives in Settings.
    var refresh by remember { mutableIntStateOf(0) }
    val activity = context as? ComponentActivity
    DisposableEffect(activity) {
        val observer = LifecycleEventObserver { _, event -> if (event == Lifecycle.Event.ON_RESUME) refresh++ }
        activity?.lifecycle?.addObserver(observer)
        onDispose { activity?.lifecycle?.removeObserver(observer) }
    }
    val allowed = remember(refresh) { Notifier.isAllowed(context) }
    val askable = Build.VERSION.SDK_INT >= 33 && !prefs.askedForNotifications && !allowed

    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        prefs.askedForNotifications = true
        refresh++
    }

    val restricted = remember(refresh) { StayConnectedService.batteryRestricted(context) }
    val fullScreenAllowed = remember(refresh) {
        Build.VERSION.SDK_INT < 34 ||
            context.getSystemService(android.app.NotificationManager::class.java)?.canUseFullScreenIntent() == true
    }

    FormScreen(title = "Notifications", onBack = onBack) {
        FormSection(
            footer = "Void tells you about messages and calls while it is running. With \"Stay connected\" on, it " +
                "keeps running in the background — screen off and phone locked too — so messages are notified " +
                "and calls ring. That uses more battery. Nothing about these goes through Google.",
        ) {
            FormRow(
                title = "Notifications",
                value = when {
                    allowed -> "Allowed"
                    askable -> "Not asked yet"
                    else -> "Off in Settings"
                },
                modifier = Modifier.testTag("notificationStatus"),
            )
            if (!allowed) {
                RowDivider()
                if (askable) {
                    ButtonRow("Allow notifications", onClick = {
                        state.expectSystemUi()
                        ask.launch(Manifest.permission.POST_NOTIFICATIONS)
                    })
                } else {
                    ButtonRow("Allow in Settings", onClick = {
                        state.expectSystemUi()
                        val intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                            .putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
                        runCatching { context.startActivity(intent) }
                    })
                }
            }
            RowDivider()
            ToggleRow(
                title = "Stay connected",
                checked = prefs.stayConnected,
                onCheckedChange = { state.setStayConnected(it) },
                modifier = Modifier.testTag("stayConnectedToggle"),
            )
            if (prefs.stayConnected && restricted) {
                RowDivider()
                ButtonRow("Let Void run in the background", onClick = {
                    state.expectSystemUi()
                    @android.annotation.SuppressLint("BatteryLife")
                    val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)
                        .setData(android.net.Uri.parse("package:${context.packageName}"))
                    runCatching { context.startActivity(intent) }
                })
            }
            if (!fullScreenAllowed) {
                RowDivider()
                ButtonRow("Show calls on the lock screen", onClick = {
                    state.expectSystemUi()
                    val intent = Intent(Settings.ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT)
                        .setData(android.net.Uri.parse("package:${context.packageName}"))
                    runCatching { context.startActivity(intent) }
                })
            }
        }
        FormSection(
            header = "What a notification says",
            footer = "Whatever you pick here is shown to anyone holding your phone, without unlocking it, and " +
                "kept by Android until you clear it.",
        ) {
            // Least revealing first, as with retention.
            NotificationContent.entries.forEachIndexed { index, option ->
                if (index > 0) RowDivider()
                ChoiceRow(
                    title = option.label,
                    selected = prefs.notificationContent == option,
                    onClick = { prefs.updateNotificationContent(option) },
                    modifier = Modifier.testTag("notificationContent-${option.key}"),
                )
            }
        }
    }
}

// --- What Void protects, from Security (FR-UI-05) -------------------------------------------------------

@Composable
fun ProtectionsScreen(onBack: () -> Unit) {
    VoidScreen(title = "What Void protects", onBack = onBack) {
        ProtectionScreen(onAcknowledge = null)
    }
}
