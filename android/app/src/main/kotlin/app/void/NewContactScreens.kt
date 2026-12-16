package app.void

import android.app.Activity
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.PersistableBundle
import android.view.WindowManager
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ChatBubble
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.PersonAdd
import androidx.compose.material.icons.filled.QrCode
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import kotlin.math.max
import kotlinx.coroutines.delay

/*
 * Adding a contact (FR-DISC-01), both ways round: show my code to someone, or
 * scan or paste theirs. Each invitation is for one person and is one QR code
 * (D-027). The mirror of iOS's `NewContactView`.
 */

private enum class AddMode { SHOW_CODE, SCAN }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NewContactScreen(state: AppState) {
    // Adding someone takes a minute or two of both phones staying awake: the
    // code being parked, their reply being collected. A screen that locks
    // itself in the middle pauses all of it.
    KeepScreenOn()
    var mode by remember { mutableStateOf(if (state.openedInvite != null) AddMode.SCAN else AddMode.SHOW_CODE) }
    var contactLabel by remember { mutableStateOf("") }
    var scanning by remember { mutableStateOf(false) }
    var confirmName by remember { mutableStateOf("") }
    var confirmMessage by remember { mutableStateOf("") }
    // Ticks once a second, so what the screen says while waiting can change
    // the longer it waits.
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(Unit) {
        while (true) {
            delay(1_000)
            now = System.currentTimeMillis()
        }
    }
    val opened = state.openedInvite
    LaunchedEffect(opened) {
        if (opened == null) return@LaunchedEffect
        mode = AddMode.SCAN
        val stage = opened.stage
        if (stage is OpenedInvite.Stage.Ready && confirmName.isEmpty()) confirmName = stage.inviterName
    }

    Box(Modifier.fillMaxSize()) {
        FormScreen(title = "Add a contact", onBack = { state.newContactScreenClosed() }, backLabel = "Close") {
            val connecting = state.connecting
            if (connecting != null) {
                ConnectingSection(state, connecting)
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                        SegmentedButton(
                            selected = mode == AddMode.SHOW_CODE,
                            onClick = { mode = AddMode.SHOW_CODE },
                            shape = SegmentedButtonDefaults.itemShape(0, 2),
                            modifier = Modifier.testTag("showCodeTab"),
                        ) { Text("Show my code") }
                        SegmentedButton(
                            selected = mode == AddMode.SCAN,
                            onClick = { mode = AddMode.SCAN },
                            shape = SegmentedButtonDefaults.itemShape(1, 2),
                            modifier = Modifier.testTag("scanTab"),
                        ) { Text("Scan or paste") }
                    }
                    FormFooter("Only one of you needs to do this: one shows a code, the other scans it.")
                }
                when (mode) {
                    AddMode.SHOW_CODE -> ShowCode(state, contactLabel, onLabelChange = { contactLabel = it })
                    AddMode.SCAN -> ScanOrPaste(
                        state = state,
                        nowMs = now,
                        confirmName = confirmName,
                        onConfirmName = { confirmName = it },
                        confirmMessage = confirmMessage,
                        onConfirmMessage = { confirmMessage = it },
                        onScan = { scanning = true },
                    )
                }
            }
        }
        if (scanning) {
            InviteScanScreen(
                onScanned = { link ->
                    scanning = false
                    state.openInvite(link)
                },
                onCancel = { scanning = false },
            )
        }
    }
}

// --- connecting ---------------------------------------------------------------------

@Composable
private fun ConnectingSection(state: AppState, connection: ConnectingContact) {
    FormSection(
        footer = if (connection.confirmed) null else "You can close this; Void tells you when it's done, as long as it stays open.",
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 22.dp, horizontal = 16.dp)
                .semantics(mergeDescendants = true) {}
                .testTag("connectingStatus"),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            val remaining = connection.remaining
            when {
                connection.confirmed -> {
                    Icon(Icons.Filled.CheckCircle, contentDescription = null, tint = VoidColors.verified, modifier = Modifier.size(52.dp))
                    Text("Connected with ${connection.name}", style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center)
                    Text("You can message each other now.", color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                remaining != null && remaining > 0 -> {
                    LinearProgressIndicator(
                        progress = { max(0, connection.total - remaining).toFloat() / max(1, connection.total) },
                        modifier = Modifier.fillMaxWidth(),
                        color = accent,
                    )
                    Text(
                        "Sending your reply to ${connection.name} — about ${max(2, remaining * 2)} seconds. " +
                            "Keep Void open until it's done.",
                        textAlign = TextAlign.Center,
                    )
                }
                else -> {
                    CircularProgressIndicator(color = accent)
                    Text(
                        "Sent. Waiting for ${connection.name}'s phone to pick it up — keep Void open on both " +
                            "phones. This usually takes under a minute.",
                        textAlign = TextAlign.Center,
                    )
                }
            }
        }
        RowDivider()
        ButtonRow(
            "Open chat",
            onClick = { state.openConnected(connection.fingerprint) },
            icon = Icons.Filled.ChatBubble,
            modifier = Modifier.testTag("openConnectedChat"),
        )
        RowDivider()
        if (connection.confirmed) {
            ButtonRow(
                "Done",
                onClick = {
                    state.dismissConnecting()
                    state.newContactScreenClosed()
                },
                modifier = Modifier.testTag("connectedDone"),
            )
        } else {
            ButtonRow("Add someone else", onClick = { state.stopShowingConnection() })
        }
    }
}

// --- show my code ---------------------------------------------------------------------

@Composable
private fun ShowCode(state: AppState, contactLabel: String, onLabelChange: (String) -> Unit) {
    val context = LocalContext.current
    val invite = state.shownInvite
    if (invite != null) {
        FullBrightness()
        FormSection(
            card = false,
            footer = "One code is for one person, and it works for 24 hours. Anyone who has it can use it, so " +
                "send the link only to them.",
        ) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Box(
                    modifier = Modifier
                        .widthIn(max = 320.dp)
                        .fillMaxWidth()
                        .aspectRatio(1f)
                        .shadow(18.dp, RoundedCornerShape(22.dp), ambientColor = accent, spotColor = accent)
                        .clip(RoundedCornerShape(22.dp))
                        .background(Color.White)
                        .padding(14.dp)
                        .testTag("inviteQRCode"),
                ) {
                    InviteQrCode(invite.link, Modifier.fillMaxSize())
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    when {
                        invite.joinedName != null ->
                            Icon(Icons.Filled.CheckCircle, contentDescription = null, tint = VoidColors.verified, modifier = Modifier.size(20.dp))
                        invite.uploadRemaining != 0 && !invite.expired ->
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = accent)
                        !invite.expired ->
                            Icon(Icons.Filled.Wifi, contentDescription = null, tint = accent, modifier = Modifier.size(20.dp))
                    }
                    Text(
                        inviteStatus(invite, state.isOffline),
                        style = MaterialTheme.typography.bodyMedium,
                        color = if (invite.joinedName == null) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onSurface,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.testTag("inviteStatus"),
                    )
                }
                // The link goes out only once the invitation is on the relay.
                // Sending it sooner meant switching to another app mid-upload,
                // the system pausing Void, and the other person waiting for an
                // invitation that never finished arriving.
                val ready = invite.uploadRemaining == 0 && !invite.expired && invite.joinedName == null
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = {
                            state.expectSystemUi()
                            FileHandoff.shareText(context, shareText(invite.link))
                        },
                        enabled = ready,
                        colors = ButtonDefaults.buttonColors(containerColor = accent),
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("shareInviteButton"),
                    ) {
                        Icon(Icons.Filled.Share, contentDescription = null, modifier = Modifier.padding(end = 6.dp).size(18.dp))
                        Text("Share link")
                    }
                    OutlinedButton(
                        onClick = { copySensitive(context, invite.link) },
                        enabled = ready,
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("copyInviteButton"),
                    ) {
                        Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.padding(end = 6.dp).size(18.dp))
                        Text("Copy")
                    }
                }
            }
        }
        FormSection {
            val joined = invite.joinedFingerprint
            when {
                joined != null -> {
                    ButtonRow("Open chat", onClick = { state.openConnected(joined) }, modifier = Modifier.testTag("openJoinedChat"))
                    RowDivider()
                    ButtonRow("Done", onClick = { state.newContactScreenClosed() })
                }
                invite.joinedName != null -> ButtonRow("Done", onClick = { state.newContactScreenClosed() })
                else -> {
                    ButtonRow("Make a code for someone else", onClick = {
                        onLabelChange("")
                        state.dismissShownInvite()
                    })
                    RowDivider()
                    ButtonRow("Cancel this invitation", onClick = { state.cancelShownInvite() }, destructive = true)
                }
            }
        }
    } else {
        FormSection(
            header = "Who's this for?",
            footer = "Only you see this. They'll appear under this name when they connect.",
        ) {
            VoidTextField(
                value = contactLabel,
                onValueChange = onLabelChange,
                placeholder = "Their name (optional)",
                inCard = true,
                modifier = Modifier.testTag("contactLabelField"),
            )
        }
        FormSection(
            header = "Your name on invitations",
            footer = "Shown to whoever opens your invitation, so they know it's from you. Anyone can type any " +
                "name, which is why you compare security codes.",
        ) {
            VoidTextField(
                value = state.inviteName,
                onValueChange = { state.inviteName = it },
                placeholder = "Your name (optional)",
                inCard = true,
                modifier = Modifier.testTag("inviteNameField"),
            )
        }
        PrimaryButton(
            "Create a code",
            onClick = { state.createInvite(contactLabel) },
            icon = Icons.Filled.QrCode,
            modifier = Modifier.testTag("createInviteButton"),
        )
    }
}

/**
 * What "Share link" sends: the link, and what to do with it, since a messaging
 * app may not make a `void://` link tappable. Pasting the whole message into
 * Void works too: it finds the link inside.
 */
private fun shareText(link: String): String =
    "Add me on Void: $link\n\nIf the link doesn't open, copy this message, open Void, tap the new-chat button, " +
        "choose \"Scan or paste\" and paste it."

private fun inviteStatus(invite: ShownInvite, offline: Boolean): String {
    val who = invite.contactLabel.ifEmpty { "them" }
    invite.joinedName?.let { return "$it joined. You can message them now." }
    if (invite.expired) return "This code expired. Make a new one."
    return when (val remaining = invite.uploadRemaining) {
        null -> "Getting it ready…"
        0 -> "Ready. Show this code to $who, or send them the link. Keep Void open until they've joined — it " +
            "takes about a minute after they scan."
        else -> if (offline) {
            "Waiting for the network. The code will work once Void is online."
        } else {
            // One record leaves per one-second slot; over Tor a slot is
            // sometimes missed, so allow two.
            "Getting it ready — about ${max(2, remaining * 2)} seconds. Keep Void open until then. They can " +
                "scan it now and wait; the link can be sent once it's ready."
        }
    }
}

/** Copy an invitation link, marked sensitive so the keyboard and clipboard preview don't show it. */
private fun copySensitive(context: Context, text: String) {
    val clipboard = context.getSystemService(ClipboardManager::class.java) ?: return
    val clip = ClipData.newPlainText("Void invitation", text)
    clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
    clipboard.setPrimaryClip(clip)
}

private fun pasted(context: Context): String? {
    val clipboard = context.getSystemService(ClipboardManager::class.java) ?: return null
    val item = clipboard.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0) ?: return null
    return item.coerceToText(context)?.toString()
}

/** Turns the screen up while a code is shown, so the other camera can read it in any light. */
@Composable
private fun FullBrightness() {
    val context = LocalContext.current
    DisposableEffect(Unit) {
        val window = (context as? Activity)?.window
        val previous = window?.attributes?.screenBrightness
        window?.let {
            it.attributes = it.attributes.apply { screenBrightness = WindowManager.LayoutParams.BRIGHTNESS_OVERRIDE_FULL }
        }
        onDispose {
            window?.let {
                it.attributes = it.attributes.apply {
                    screenBrightness = previous ?: WindowManager.LayoutParams.BRIGHTNESS_OVERRIDE_NONE
                }
            }
        }
    }
}

// --- scan or paste --------------------------------------------------------------------

@Composable
private fun ScanOrPaste(
    state: AppState,
    nowMs: Long,
    confirmName: String,
    onConfirmName: (String) -> Unit,
    confirmMessage: String,
    onConfirmMessage: (String) -> Unit,
    onScan: () -> Unit,
) {
    val context = LocalContext.current
    var pastedLink by remember { mutableStateOf("") }
    val opened = state.openedInvite
    if (opened == null) {
        PrimaryButton(
            "Scan their code",
            onClick = onScan,
            icon = Icons.Filled.QrCodeScanner,
            modifier = Modifier.testTag("scanCodeButton"),
        )
        FormSection(
            header = "Or paste their link",
            footer = "The whole message they sent is fine; Void finds the link in it. Keep Void open while it connects.",
        ) {
            ButtonRow(
                "Paste",
                onClick = {
                    val text = pasted(context)
                    if (text.isNullOrBlank()) {
                        state.lastError = "There's nothing to paste. Copy their message or link first."
                    } else {
                        state.openInvite(text)
                    }
                },
                icon = Icons.Filled.ContentPaste,
                modifier = Modifier.testTag("pasteInviteButton"),
            )
            RowDivider()
            VoidTextField(
                value = pastedLink,
                onValueChange = { pastedLink = it },
                placeholder = "void://…",
                monospace = true,
                inCard = true,
                modifier = Modifier.testTag("pasteLinkField"),
            )
            RowDivider()
            ButtonRow(
                "Open",
                onClick = {
                    state.openInvite(pastedLink)
                    pastedLink = ""
                },
                enabled = pastedLink.isNotBlank(),
                modifier = Modifier.testTag("openLinkButton"),
            )
        }
        return
    }
    when (val stage = opened.stage) {
        OpenedInvite.Stage.Fetching -> {
            val waited = (nowMs - opened.openedAtMs) / 1000
            FormSection(
                footer = if (waited < 90) {
                    "This finishes about a minute after their code says Ready. Keep Void open."
                } else {
                    "Look at their screen: their code is only ready once it says Ready, and only while Void is open " +
                        "on their phone. This finishes by itself as soon as it is — keep Void open here too. If they " +
                        "cancelled that code, ask for a new one."
                },
            ) {
                Row(
                    modifier = Modifier.padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp, color = accent)
                    Text(
                        if (waited < 90) "Getting their invitation…" else "Still waiting for their invitation…",
                        modifier = Modifier.testTag("fetchingStatus"),
                    )
                }
                RowDivider()
                ButtonRow("Cancel", onClick = { state.cancelOpenedInvite() })
            }
        }
        is OpenedInvite.Stage.Ready -> {
            FormSection(
                header = if (stage.inviterName.isEmpty()) "Connect with this person?" else "Connect with ${stage.inviterName}?",
                footer = "Their security code is ${VoidCore.fingerprintRenderWords(stage.fingerprint)}. Compare it " +
                    "with them in person to be sure it's really them.",
            ) {
                VoidTextField(
                    value = confirmName,
                    onValueChange = onConfirmName,
                    placeholder = "Their name",
                    inCard = true,
                    modifier = Modifier.testTag("confirmNameField"),
                )
                RowDivider()
                VoidTextField(
                    value = confirmMessage,
                    onValueChange = onConfirmMessage,
                    placeholder = "First message (optional)",
                    singleLine = false,
                    maxLines = 4,
                    inCard = true,
                    modifier = Modifier.testTag("confirmMessageField"),
                )
            }
            PrimaryButton(
                "Connect",
                onClick = { state.confirmOpenedInvite(confirmName, confirmMessage) },
                icon = Icons.Filled.PersonAdd,
                modifier = Modifier.testTag("confirmInviteButton"),
            )
            FormSection {
                ButtonRow("Cancel", onClick = {
                    onConfirmName("")
                    onConfirmMessage("")
                    state.cancelOpenedInvite()
                })
            }
        }
        is OpenedInvite.Stage.AlreadyConnected -> {
            FormSection {
                FormRow(
                    "You're already connected with ${stage.name.ifEmpty { "this person" }}.",
                    icon = Icons.Filled.CheckCircle,
                    iconTint = VoidColors.verified,
                    modifier = Modifier.testTag("alreadyConnectedStatus"),
                )
                RowDivider()
                ButtonRow("Open chat", onClick = { state.openConnected(stage.fingerprint) })
            }
            FormSection(
                footer = "Connect again only if ${stage.name.ifEmpty { "they" }} can't see you in their Void — for " +
                    "example, after reinstalling it. Your messages stay as they are.",
            ) {
                ButtonRow("Connect again", onClick = { state.confirmOpenedInvite("", "", again = true) })
                RowDivider()
                ButtonRow("Cancel", onClick = { state.cancelOpenedInvite() })
            }
        }
        is OpenedInvite.Stage.Failed -> {
            FormSection {
                Text(stage.message, modifier = Modifier.padding(16.dp))
                RowDivider()
                ButtonRow("Try another invitation", onClick = { state.cancelOpenedInvite() })
            }
        }
    }
}
