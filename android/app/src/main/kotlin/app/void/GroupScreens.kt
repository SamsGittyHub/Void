package app.void

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.automirrored.filled.Logout
import androidx.compose.material.icons.filled.PersonAdd
import androidx.compose.material.icons.filled.PersonRemove
import androidx.compose.material.icons.filled.RadioButtonUnchecked
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp

/*
 * Group conversations (D-035): making one, and seeing and changing who is in
 * it — the mirror of iOS's `GroupViews.swift`. A group's messages show in the
 * same conversation screen as anyone's; what is here is everything around them.
 *
 * What a group costs, said where the user decides (FR-UI-03): each message goes
 * to every member separately, and members who are not each other's contacts
 * hear each other through the person who made the group.
 */

private const val GROUP_EXPLANATION =
    "Each message goes to every member separately, end to end. Members who aren't each other's contacts " +
        "hear each other through you, so your phone passes their messages on while Void is open."

@Composable
fun NewGroupScreen(state: AppState, route: Route) {
    val nav = LocalNavigator.current
    var name by remember { mutableStateOf("") }
    var chosen by remember { mutableStateOf(setOf<String>()) }
    var creating by remember { mutableStateOf(false) }
    FormScreen(
        title = "New group",
        onBack = { nav.close(route) },
        backLabel = "Cancel",
        actions = {
            TextButton(
                onClick = {
                    creating = true
                    val members = state.conversations.filter { it.key in chosen }.map { it.id }
                    state.createGroup(name.trim(), members) { key ->
                        nav.close(route)
                        state.openConversation(key)
                    }
                },
                enabled = chosen.isNotEmpty() && !creating,
                modifier = Modifier.testTag("createGroupButton"),
            ) { Text("Create", fontWeight = FontWeight.SemiBold) }
        },
    ) {
        FormSection(footer = "Everyone in the group sees this name.") {
            VoidTextField(
                value = name,
                onValueChange = { name = it },
                placeholder = "Group name",
                inCard = true,
                modifier = Modifier.testTag("groupNameField"),
            )
        }
        FormSection(header = "Members", footer = GROUP_EXPLANATION) {
            ContactChooser(state, chosen, excluding = emptySet(), onChange = { chosen = it })
        }
    }
}

/** The user's contacts, each with a tick to choose them. */
@Composable
private fun ContactChooser(state: AppState, chosen: Set<String>, excluding: Set<String>, onChange: (Set<String>) -> Unit) {
    val contacts = state.conversations
        .filter { !it.isGroup && it.key !in excluding }
        .sortedWith(compareBy(String.CASE_INSENSITIVE_ORDER) { it.name })
    if (contacts.isEmpty()) {
        Text(
            "Everyone you're connected with is already here. Add a contact first to add them.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(16.dp),
        )
    }
    contacts.forEachIndexed { index, contact ->
        if (index > 0) RowDivider()
        val isChosen = contact.key in chosen
        val canReceive = contact.trust.canSend && !contact.needsReconnecting
        FormRow(
            title = contact.displayName,
            enabled = canReceive,
            onClick = { onChange(if (isChosen) chosen - contact.key else chosen + contact.key) },
            modifier = Modifier
                .semantics {
                    selected = isChosen
                    stateDescription = if (isChosen) "Chosen" else "Not chosen"
                }
                .testTag("chooseContact-${contact.name}"),
            leading = { Avatar(contact.name, contact.id, size = 36.dp) },
            trailing = {
                Icon(
                    if (isChosen) Icons.Filled.CheckCircle else Icons.Filled.RadioButtonUnchecked,
                    contentDescription = null,
                    tint = if (isChosen) accent else MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f),
                )
            },
        )
    }
}

@Composable
fun GroupDetailsScreen(state: AppState, route: Route.GroupDetails) {
    val nav = LocalNavigator.current
    val group = state.groups.firstOrNull { it.key == route.key }
    if (group == null) {
        LaunchedEffect(route) { nav.close(route) }
        return
    }
    val canManage = group.isAdmin && group.isActive
    var renaming by remember { mutableStateOf(false) }
    var confirmingLeave by remember { mutableStateOf(false) }

    FormScreen(title = "Group", onBack = { nav.close(route) }, backLabel = "Done") {
        Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
            GroupAvatar(group.id, size = 76.dp)
            Text(group.title, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center)
            Text(group.description, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        FormSection(
            header = "Members",
            footer = if (canManage) {
                "You made this group, so you choose who is in it. Remove someone with the button beside their name. " +
                    GROUP_EXPLANATION
            } else {
                "Only the person who made this group can add or remove people. Someone who isn't one of your " +
                    "contacts is named by them."
            },
        ) {
            group.members.forEachIndexed { index, member ->
                if (index > 0) RowDivider()
                MemberRow(
                    member = member,
                    isAdmin = index == 0,
                    onRemove = if (canManage && index != 0) {
                        {
                            val others = group.members.drop(1).map { it.fingerprint }.filter { !it.contentEquals(member.fingerprint) }
                            state.setGroupMembers(group.id, others)
                        }
                    } else {
                        null
                    },
                )
            }
            if (canManage) {
                RowDivider()
                ButtonRow(
                    "Add people",
                    onClick = { nav.push(Route.AddMembers(route.key)) },
                    icon = Icons.Filled.PersonAdd,
                    modifier = Modifier.testTag("addGroupMembers"),
                )
            }
        }
        if (canManage) {
            FormSection {
                ButtonRow("Rename group", onClick = { renaming = true }, icon = Icons.Filled.Edit)
            }
        }
        if (group.isActive) {
            FormSection {
                ButtonRow(
                    if (group.isAdmin) "Close group" else "Leave group",
                    onClick = { confirmingLeave = true },
                    destructive = true,
                    icon = Icons.AutoMirrored.Filled.Logout,
                    modifier = Modifier.testTag("leaveGroupButton"),
                )
            }
        }
    }

    if (renaming) {
        RenameDialog(
            title = "Rename group",
            initial = group.name,
            message = "Everyone in the group sees this name.",
            onSave = { state.renameGroup(group.id, it) },
            onDismiss = { renaming = false },
        )
    }
    if (confirmingLeave) {
        AlertDialog(
            onDismissRequest = { confirmingLeave = false },
            title = { Text(if (group.isAdmin) "Close this group for everyone?" else "Leave this group?") },
            text = {
                Text(
                    if (group.isAdmin) {
                        "You made it, so it ends when you leave: no one can send to it after. Messages already here stay until they expire."
                    } else {
                        "You'll stop getting its messages. Those already here stay until they expire."
                    },
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirmingLeave = false
                    state.leaveGroup(group.id)
                }) { Text(if (group.isAdmin) "Close group" else "Leave group", color = VoidColors.danger) }
            },
            dismissButton = { TextButton(onClick = { confirmingLeave = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun MemberRow(member: GroupMember, isAdmin: Boolean, onRemove: (() -> Unit)?) {
    FormRow(
        title = member.name,
        subtitle = if (!member.isContact && member.name != "You") "Not one of your contacts" else null,
        modifier = Modifier.semantics(mergeDescendants = true) {},
        leading = { Avatar(member.name, member.fingerprint, size = 36.dp) },
        trailing = {
            if (isAdmin) {
                Text("Made the group", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (onRemove != null) {
                IconButton(onClick = onRemove, modifier = Modifier.size(36.dp)) {
                    Icon(Icons.Filled.PersonRemove, contentDescription = "Remove ${member.name}", tint = VoidColors.danger)
                }
            }
        },
    )
}

@Composable
fun AddMembersScreen(state: AppState, route: Route.AddMembers) {
    val nav = LocalNavigator.current
    val group = state.groups.firstOrNull { it.key == route.key }
    if (group == null) {
        LaunchedEffect(route) { nav.close(route) }
        return
    }
    var chosen by remember { mutableStateOf(setOf<String>()) }
    FormScreen(
        title = "Add people",
        onBack = { nav.close(route) },
        backLabel = "Cancel",
        actions = {
            TextButton(
                onClick = {
                    val existing = group.members.drop(1).map { it.fingerprint }
                    val added = state.conversations.filter { it.key in chosen }.map { it.id }
                    state.setGroupMembers(group.id, existing + added)
                    nav.close(route)
                },
                enabled = chosen.isNotEmpty(),
            ) { Text("Add", fontWeight = FontWeight.SemiBold) }
        },
    ) {
        FormSection(footer = "They'll see who is in the group, and messages from now on — not earlier ones.") {
            ContactChooser(state, chosen, excluding = group.members.map { it.key }.toSet(), onChange = { chosen = it })
        }
    }
}
