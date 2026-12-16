package app.void

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.PersonRemove
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/*
 * Who someone is, how sure you are of it, and what to do about that; and
 * comparing security codes (FR-DISC-04).
 */

@Composable
fun ContactDetailsScreen(state: AppState, route: Route.ContactDetails) {
    val nav = LocalNavigator.current
    val conversation = state.conversation(route.key)
    if (conversation == null) {
        LaunchedEffect(route) { nav.close(route) }
        return
    }
    val name = conversation.displayName
    val trust = conversation.trust
    val timer = conversation.timer
    var renaming by remember { mutableStateOf(false) }
    var confirmingRemove by remember { mutableStateOf(false) }
    var confirmingBlock by remember { mutableStateOf(false) }

    FormScreen(title = "", onBack = { nav.close(route) }, backLabel = "Done") {
        Column(
            modifier = Modifier.fillMaxWidth(),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Avatar(conversation.name, conversation.id, size = 84.dp)
            Text(name, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center)
            TrustBadge(trust, compact = false)
            Text(
                trust.guidance,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
                modifier = Modifier.padding(horizontal = 12.dp),
            )
        }
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            PrimaryButton(
                "Compare security codes",
                onClick = { nav.push(Route.Verification(route.key)) },
                icon = Icons.Filled.VerifiedUser,
                modifier = Modifier.testTag("compareCodesButton"),
            )
            OutlinedButton(
                onClick = { renaming = true },
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("renameContactButton"),
            ) {
                Icon(Icons.Filled.Edit, contentDescription = null, modifier = Modifier.padding(end = 8.dp))
                Text("Rename")
            }
        }
        FormSection(header = "Their security code") {
            SelectionContainer {
                Text(
                    VoidCore.fingerprintRenderWords(conversation.id),
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodyLarge,
                    modifier = Modifier.padding(16.dp).semantics { contentDescription = spelledOut(VoidCore.fingerprintRenderWords(conversation.id)) },
                )
            }
        }
        if (conversation.needsReconnecting) {
            FormFooter(
                "Restored from your recovery file. To message them again, send them a new invitation or scan " +
                    "theirs; your history and their security code stay as they were.",
            )
        } else {
            // FR-MSG-09: set for both people, shortest first.
            FormSection(
                footer = if (timer == DisappearingTimer.OFF) {
                    "New messages are kept as long as your Message history setting says."
                } else {
                    "New messages disappear from both phones ${timer.label} after they're sent. " +
                        "${conversation.name.ifBlank { "They" }} can see and change this."
                },
            ) {
                MenuPickerRow(
                    title = "Disappearing messages",
                    icon = Icons.Filled.Timer,
                    options = DisappearingTimer.ordered,
                    selected = timer,
                    label = { it.label },
                    onSelect = { state.setDisappearingTimer(it, conversation.id) },
                    modifier = Modifier.testTag("disappearingTimerPicker"),
                )
            }
        }
        FormSection {
            ButtonRow(
                "Remove contact",
                onClick = { confirmingRemove = true },
                destructive = true,
                icon = Icons.Filled.PersonRemove,
                modifier = Modifier.testTag("removeContactButton"),
            )
            RowDivider()
            ButtonRow(
                "Block",
                onClick = { confirmingBlock = true },
                destructive = true,
                icon = Icons.Filled.Block,
                modifier = Modifier.testTag("blockContactButton"),
            )
        }
    }

    if (renaming) {
        RenameDialog(
            title = "Rename",
            initial = conversation.name,
            message = "Only you see this name.",
            onSave = { state.renameContact(conversation.id, it) },
            onDismiss = { renaming = false },
        )
    }
    if (confirmingRemove) {
        ChoiceDialog(
            title = "Remove ${conversation.name.ifBlank { "this contact" }}?",
            message = "They won't be told. Anything they send from now on goes nowhere. To talk again, one of you shares a new invitation.",
            choices = listOf(
                DialogChoice("Remove and delete messages", destructive = true) {
                    nav.close(route)
                    state.removeContact(conversation.id, deleteHistory = true)
                },
                DialogChoice("Remove, keep messages", destructive = true) {
                    nav.close(route)
                    state.removeContact(conversation.id, deleteHistory = false)
                },
            ),
            onDismiss = { confirmingRemove = false },
        )
    }
    if (confirmingBlock) {
        ChoiceDialog(
            title = "Block ${conversation.name.ifBlank { "this contact" }}?",
            message = "They won't be told. They're removed, and Void refuses to connect with them again — even " +
                "through an invitation — until you unblock them in Security.",
            choices = listOf(
                DialogChoice("Block and delete messages", destructive = true) {
                    nav.close(route)
                    state.blockContact(conversation.id, deleteHistory = true)
                },
                DialogChoice("Block, keep messages", destructive = true) {
                    nav.close(route)
                    state.blockContact(conversation.id, deleteHistory = false)
                },
            ),
            onDismiss = { confirmingBlock = false },
        )
    }
}

/** A name only this phone uses: renaming tells nobody. */
@Composable
fun RenameDialog(title: String, initial: String, message: String, onSave: (String) -> Unit, onDismiss: () -> Unit) {
    var name by remember { mutableStateOf(initial) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(message, style = MaterialTheme.typography.bodyMedium)
                VoidTextField(value = name, onValueChange = { name = it }, placeholder = "Name", modifier = Modifier.testTag("renameField"))
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    onSave(name)
                    onDismiss()
                },
                modifier = Modifier.testTag("renameSave"),
            ) { Text("Save") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

// --- verification (FR-DISC-04) -------------------------------------------------------------

@Composable
fun VerificationScreen(state: AppState, route: Route.Verification) {
    val nav = LocalNavigator.current
    val conversation = state.conversation(route.key)
    if (conversation == null) {
        LaunchedEffect(route) { nav.close(route) }
        return
    }
    val theirCode = VoidCore.fingerprintRenderWords(conversation.id)
    FormScreen(title = "Compare codes", onBack = { nav.close(route) }, backLabel = "Not now") {
        Text(
            "Compare these codes with ${conversation.name.ifBlank { "them" }} in person, or on a call where you " +
                "recognise their voice. Do not compare them inside Void — if someone is intercepting this " +
                "conversation, they would be showing you their own codes.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        CodeCard("Their code", theirCode, highlight = true)
        CodeCard("Your code", state.fingerprintWords, highlight = false)
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            PrimaryButton(
                "The codes match",
                onClick = {
                    state.handleVerificationResult(conversation.id, matched = true)
                    nav.close(route)
                },
                tint = VoidColors.verified,
                icon = Icons.Filled.CheckCircle,
                modifier = Modifier.testTag("codesMatchButton"),
            )
            OutlinedButton(
                onClick = {
                    state.handleVerificationResult(conversation.id, matched = false)
                    nav.close(route)
                },
                colors = ButtonDefaults.outlinedButtonColors(contentColor = VoidColors.danger),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("codesDontMatchButton"),
            ) {
                Icon(Icons.Filled.Warning, contentDescription = null, modifier = Modifier.padding(end = 8.dp))
                Text("They don't match")
            }
        }
        Text(
            "If the codes don't match, stop using this conversation and reach the person another way. Void will pause messaging.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun CodeCard(title: String, code: String, highlight: Boolean) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(if (highlight) accent.copy(alpha = 0.10f) else MaterialTheme.colorScheme.surfaceContainer)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(
            title.uppercase(),
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        SelectionContainer {
            Text(
                code,
                fontFamily = FontFamily.Monospace,
                fontSize = 19.sp,
                fontWeight = FontWeight.Medium,
                modifier = Modifier.semantics { contentDescription = spelledOut(code) },
            )
        }
    }
}

/**
 * NFR-COMP-04: someone comparing codes with a screen reader needs them
 * spelled, not read as invented words. "lusab" pronounced by TalkBack is not
 * something two people can reliably match.
 */
fun spelledOut(code: String): String =
    code.replace("\n", ", ")
        .split("-")
        .joinToString(", then ") { word -> word.toCharArray().joinToString(" ") }
