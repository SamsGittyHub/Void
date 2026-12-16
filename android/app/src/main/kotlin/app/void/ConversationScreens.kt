package app.void

import android.Manifest
import android.content.pm.PackageManager
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.AttachFile
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Done
import androidx.compose.material.icons.filled.DoneAll
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.GroupAdd
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.PanTool
import androidx.compose.material.icons.filled.PersonAdd
import androidx.compose.material.icons.filled.PhotoCamera
import androidx.compose.material.icons.filled.PhotoLibrary
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Schedule
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Videocam
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.filled.WifiOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/*
 * The conversation list and a conversation — the mirror of iOS's
 * `ConversationViews.swift`.
 *
 * Two requirements drive almost every decision here:
 *
 * - FR-UI-03: security state is shown as plain-language conversation status
 *   (verified / unverified / key changed), not as jargon or iconography the
 *   user must learn.
 * - FR-DISC-05: a changed identity key **blocks** messaging until the user
 *   acknowledges it. Blocks, not warns. The composer is replaced, not disabled.
 */

// --- the list --------------------------------------------------------------------

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConversationListScreen(state: AppState) {
    val nav = LocalNavigator.current
    var search by remember { mutableStateOf("") }
    val query = search.trim()
    val shown = if (query.isEmpty()) {
        state.conversations
    } else {
        state.conversations.filter { it.name.contains(query, ignoreCase = true) }
    }
    Column(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        TopAppBar(
            title = { Text("Chats", fontWeight = FontWeight.Bold, fontSize = 30.sp) },
            actions = {
                IconButton(
                    onClick = { nav.push(Route.NewGroup) },
                    enabled = !state.conversations.all { it.isGroup },
                    modifier = Modifier.testTag("newGroupButton"),
                ) {
                    Icon(Icons.Filled.GroupAdd, contentDescription = "New group", tint = accent)
                }
                IconButton(
                    onClick = { state.showingNewContact = true },
                    modifier = Modifier.testTag("addContactButton"),
                ) {
                    Icon(Icons.Filled.PersonAdd, contentDescription = "Add contact", tint = accent)
                }
            },
            colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
        )
        if (state.conversations.isNotEmpty()) {
            SearchField(search, onChange = { search = it })
        }
        Box(Modifier.weight(1f)) {
            LazyColumn(
                modifier = Modifier.fillMaxSize().testTag("conversationList"),
                contentPadding = PaddingValues(bottom = 12.dp),
            ) {
                item(key = "status") {
                    if (state.isOffline) {
                        OfflineCard(
                            bootstrapping = state.torStatus == TorStatus.BOOTSTRAPPING ||
                                state.torStatus == TorStatus.NOT_STARTED,
                        )
                    } else {
                        ConnectionIndicator()
                    }
                }
                items(shown, key = { it.key }) { conversation ->
                    ConversationRow(conversation, onClick = { state.openConversation(conversation.key) })
                }
            }
            if (state.loaded && state.conversations.isEmpty()) {
                EmptyChats(onAdd = { state.showingNewContact = true })
            }
        }
    }
}

@Composable
private fun SearchField(value: String, onChange: (String) -> Unit) {
    Row(
        modifier = Modifier
            .padding(horizontal = 16.dp, vertical = 4.dp)
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(MaterialTheme.colorScheme.surfaceContainerHigh)
            .padding(horizontal = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            Icons.Filled.Search,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(20.dp),
        )
        androidx.compose.foundation.text.BasicTextField(
            value = value,
            onValueChange = onChange,
            singleLine = true,
            textStyle = MaterialTheme.typography.bodyLarge.copy(color = MaterialTheme.colorScheme.onSurface),
            cursorBrush = androidx.compose.ui.graphics.SolidColor(accent),
            modifier = Modifier.weight(1f).padding(horizontal = 8.dp, vertical = 10.dp).testTag("searchField"),
            decorationBox = { inner ->
                if (value.isEmpty()) {
                    Text("Search contacts", color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyLarge)
                }
                inner()
            },
        )
    }
}

/** A quiet line at the top of the list while everything is working: the one way Void reaches the network, and that it is up. */
@Composable
private fun ConnectionIndicator() {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 6.dp, bottom = 4.dp)
            .semantics(mergeDescendants = true) { contentDescription = "Connected over Tor" }
            .testTag("connectionIndicator"),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(7.dp).clip(CircleShape).background(VoidColors.verified))
        Spacer(Modifier.width(6.dp))
        Text(
            "Connected over Tor",
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/**
 * NFR-REL-04 and FR-TRANS-05: the user is told plainly that nothing is being
 * sent, and why that is deliberate. A generic "no connection" banner would
 * invite them to look for a workaround; there isn't one, by design.
 */
@Composable
private fun OfflineCard(bootstrapping: Boolean) {
    Row(
        modifier = Modifier
            .padding(horizontal = 16.dp, vertical = 8.dp)
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(VoidColors.warning.copy(alpha = 0.10f))
            .padding(14.dp)
            .semantics(mergeDescendants = true) {}
            .testTag("offlineCard"),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(
            if (bootstrapping) Icons.Filled.Language else Icons.Filled.WifiOff,
            contentDescription = null,
            tint = VoidColors.warning,
        )
        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(
                if (bootstrapping) "Connecting to Tor…" else "Not connected",
                style = MaterialTheme.typography.titleSmall,
            )
            Text(
                "Messages are saved on this phone and will send when Void can reach the network. " +
                    "Nothing is sent any other way.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun EmptyChats(onAdd: () -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().padding(horizontal = 36.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        HeroIcon(Icons.Filled.QrCodeScanner, size = 120)
        Spacer(Modifier.height(18.dp))
        Text("No conversations yet", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.height(10.dp))
        Text(
            "Void has no directory and no way to look people up. You start a conversation by scanning " +
                "someone's code in person, or by sending them a one-time link through another app.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(18.dp))
        PrimaryButton("Add a contact", onClick = onAdd, modifier = Modifier.widthIn(max = 240.dp).testTag("emptyAddContact"))
    }
}

@Composable
private fun ConversationRow(conversation: ConversationSummary, onClick: () -> Unit) {
    val status = conversation.group?.description ?: conversation.trust.statusLine
    val description = buildString {
        append(conversation.displayName).append(". ").append(status).append(". ").append(conversation.lastMessage)
        if (conversation.unread > 0) append(". ${conversation.unread} unread")
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 10.dp)
            // NFR-COMP-04: the security state is conveyed non-visually too.
            .semantics(mergeDescendants = true) { contentDescription = description }
            .testTag("conversationRow"),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        if (conversation.isGroup) {
            GroupAvatar(conversation.id, size = 52.dp)
        } else {
            Avatar(conversation.name, conversation.id, size = 52.dp)
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    conversation.displayName,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                val group = conversation.group
                if (group != null) GroupBadge(group) else TrustBadge(conversation.trust)
                Spacer(Modifier.weight(1f))
                conversation.lastActivity?.let {
                    Text(
                        Format.listTime(it),
                        style = MaterialTheme.typography.labelSmall,
                        color = if (conversation.unread > 0) accent else MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    conversation.lastMessage.ifEmpty { "No messages yet" },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                if (conversation.unread > 0) {
                    Text(
                        "${conversation.unread}",
                        color = Color.White,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier
                            .padding(start = 6.dp)
                            .clip(RoundedCornerShape(50))
                            .background(accent)
                            .padding(horizontal = 7.dp, vertical = 3.dp),
                    )
                }
            }
        }
    }
}

// --- a conversation ----------------------------------------------------------------

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConversationScreen(state: AppState, key: String) {
    val nav = LocalNavigator.current
    val conversation = state.conversation(key)
    if (conversation == null) {
        // Removed, or blocked: back to the list.
        LaunchedEffect(key) { state.closeConversation() }
        return
    }
    val group = conversation.group
    val trust = conversation.trust
    val subtitle = group?.description ?: trust.statusLine

    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(Modifier.fillMaxSize()) {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = { state.closeConversation() }, modifier = Modifier.testTag("backButton")) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                title = {
                    Row(
                        modifier = Modifier
                            .clip(RoundedCornerShape(12.dp))
                            .clickable {
                                nav.push(if (group != null) Route.GroupDetails(key) else Route.ContactDetails(key))
                            }
                            .semantics(mergeDescendants = true) {
                                contentDescription = "${conversation.displayName}. $subtitle. " +
                                    if (group == null) "Contact details" else "Group details"
                            }
                            .padding(vertical = 4.dp, horizontal = 4.dp)
                            .testTag("conversationTitle"),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        if (group != null) GroupAvatar(conversation.id, size = 36.dp) else Avatar(conversation.name, conversation.id, size = 36.dp)
                        Column {
                            Text(
                                conversation.displayName,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                subtitle,
                                style = MaterialTheme.typography.labelSmall,
                                color = if (group == null && trust == TrustState.KEY_CHANGED) VoidColors.warning else MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                },
                actions = {
                    // Calls are between two people (D-024): a group has none.
                    if (group == null) {
                        IconButton(
                            onClick = { state.requestCall(conversation.id, video = true) },
                            enabled = trust.canSend,
                            modifier = Modifier.testTag("videoCallButton"),
                        ) { Icon(Icons.Filled.Videocam, contentDescription = "Video call", tint = if (trust.canSend) accent else Color.Gray) }
                        IconButton(
                            onClick = { state.requestCall(conversation.id) },
                            enabled = trust.canSend,
                            modifier = Modifier.testTag("callButton"),
                        ) { Icon(Icons.Filled.Call, contentDescription = "Call", tint = if (trust.canSend) accent else Color.Gray) }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
            )
            if (group == null && trust != TrustState.VERIFIED) {
                TrustBanner(
                    trust = trust,
                    onCompare = { nav.push(Route.Verification(key)) },
                    onAcknowledge = { state.acknowledgeKeyChange(conversation.id) },
                )
            }
            MessageList(
                state = state,
                key = key,
                isGroup = group != null,
                messages = state.items(key),
                modifier = Modifier.weight(1f),
            )
            // FR-DISC-05: a changed key blocks messaging. The composer is
            // *replaced*, not disabled — a greyed-out text field invites the
            // user to look for a way around it, and there must not be one.
            when {
                conversation.canSend -> Composer(state, key, conversation)
                group != null -> ClosedNote(
                    "You're no longer in this group. Its messages stay here until they expire.",
                    tag = "groupClosed",
                )
                conversation.needsReconnecting -> ClosedNote(
                    "Restored from your recovery file. To message them again, send them a new invitation or scan theirs.",
                    tag = "needsReconnecting",
                )
                else -> BlockedComposer()
            }
        }
    }
}

@Composable
private fun TrustBanner(trust: TrustState, onCompare: () -> Unit, onAcknowledge: () -> Unit) {
    val changed = trust == TrustState.KEY_CHANGED
    val tint = if (changed) VoidColors.warning else accent
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(tint.copy(alpha = 0.08f))
            .padding(14.dp)
            .testTag("trustBanner"),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(if (changed) Icons.Filled.Warning else Icons.Filled.VerifiedUser, contentDescription = null, tint = tint)
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(trust.statusLine, style = MaterialTheme.typography.titleSmall)
            Text(trust.guidance, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.padding(top = 2.dp)) {
                Button(
                    onClick = onCompare,
                    colors = ButtonDefaults.buttonColors(containerColor = tint),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                    modifier = Modifier.heightIn(min = 34.dp).testTag("compareCodesButton"),
                ) { Text(if (changed) "Check their code" else "Compare codes", fontSize = 13.sp) }
                if (changed) {
                    // Acknowledging drops to "not verified", never straight to
                    // "verified" — dismissing a banner is not comparing codes
                    // with a person. It goes to the engine, which is what
                    // actually blocks sending.
                    OutlinedButton(
                        onClick = onAcknowledge,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                        modifier = Modifier.heightIn(min = 34.dp).testTag("acknowledgeKeyChange"),
                    ) { Text("I've checked, continue", fontSize = 13.sp) }
                }
            }
        }
    }
}

@Composable
private fun ClosedNote(text: String, tag: String) {
    Text(
        text,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        textAlign = TextAlign.Center,
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surfaceContainer)
            .navigationBarsPadding()
            .padding(16.dp)
            .testTag(tag),
    )
}

@Composable
private fun BlockedComposer() {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surfaceContainer)
            .navigationBarsPadding()
            .padding(16.dp)
            .semantics(mergeDescendants = true) {}
            .testTag("messagingPaused"),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Icon(Icons.Filled.PanTool, contentDescription = null, tint = VoidColors.warning, modifier = Modifier.size(16.dp))
            Text("Messaging is paused", style = MaterialTheme.typography.titleSmall, color = VoidColors.warning)
        }
        Text(
            "Void will not send to this contact until you have checked their new security code through another channel.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
    }
}

// --- writing --------------------------------------------------------------------------

/**
 * Text, a file, a photo or video from the camera, or a voice message. Every
 * picker and the camera are other apps: Void is told before it opens one, so
 * coming back from it does not lock Void.
 */
@Composable
private fun Composer(state: AppState, key: String, conversation: ConversationSummary) {
    val context = LocalContext.current
    val nav = LocalNavigator.current
    val scope = rememberCoroutineScope()
    var draft by remember(key) { mutableStateOf("") }
    var attachMenu by remember { mutableStateOf(false) }
    var cameraMenu by remember { mutableStateOf(false) }
    var preparing by remember { mutableStateOf(false) }
    val recorder = remember { VoiceRecorder(context) }
    var captureFile by remember { mutableStateOf<File?>(null) }
    var pendingCamera by remember { mutableStateOf<Boolean?>(null) }

    DisposableEffect(key) { onDispose { recorder.cancel() } }

    fun offer(file: OutgoingFile?, isPhoto: Boolean, failure: String) {
        if (file == null) {
            state.lastError = failure
        } else {
            nav.push(Route.SendFile(file, isPhoto, key))
        }
    }

    /** Prepare what was picked off the main thread: a photo is re-encoded, a video copied track by track. */
    fun prepare(uri: Uri, kind: String) {
        preparing = true
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    when (kind) {
                        "photo" -> OutgoingMedia.preparePhoto(context, uri)
                        "video" -> OutgoingMedia.prepareVideo(context, uri)
                        else -> OutgoingMedia.prepareFile(context, uri)
                    }
                }
            }
            preparing = false
            result.onSuccess { file ->
                offer(
                    file,
                    isPhoto = kind == "photo",
                    failure = when (kind) {
                        "photo" -> "That photo couldn't be read."
                        "video" -> "That video couldn't be read."
                        else -> "That file couldn't be read."
                    },
                )
            }.onFailure { error -> state.lastError = (error as? VoidException)?.message ?: "That file couldn't be read." }
        }
    }

    val pickMedia = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        if (uri != null) {
            val type = context.contentResolver.getType(uri).orEmpty()
            prepare(uri, if (type.startsWith("video/")) "video" else "photo")
        }
    }
    val pickFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) prepare(uri, "file")
    }
    val takePhoto = rememberLauncherForActivityResult(ActivityResultContracts.TakePicture()) { saved ->
        val taken = captureFile
        captureFile = null
        if (taken == null) return@rememberLauncherForActivityResult
        if (!saved || taken.length() == 0L) {
            TempFiles.remove(taken)
            return@rememberLauncherForActivityResult
        }
        preparing = true
        scope.launch {
            // Re-encoded from its pixels alone; the camera's own file, with
            // its location and time, is removed straight after.
            val file = withContext(Dispatchers.IO) {
                runCatching { OutgoingMedia.preparePhoto(context, taken.readBytes()) }.getOrNull().also { TempFiles.remove(taken) }
            }
            preparing = false
            offer(file, isPhoto = true, failure = "That photo couldn't be used.")
        }
    }
    val takeVideo = rememberLauncherForActivityResult(ActivityResultContracts.CaptureVideo()) { saved ->
        val taken = captureFile
        captureFile = null
        if (taken == null) return@rememberLauncherForActivityResult
        if (!saved || taken.length() == 0L) {
            TempFiles.remove(taken)
            return@rememberLauncherForActivityResult
        }
        preparing = true
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { OutgoingMedia.prepareVideo(context, Uri.fromFile(taken)) }.also { TempFiles.remove(taken) }
            }
            preparing = false
            result.onSuccess { offer(it, isPhoto = false, failure = "That video couldn't be used.") }
                .onFailure { state.lastError = (it as? VoidException)?.message ?: "That video couldn't be used." }
        }
    }

    fun launchCamera(video: Boolean) {
        val file = TempFiles.path(context, if (video) "camera.mp4" else "camera.jpg")
        captureFile = file
        val uri = FileHandoff.writableUri(context, file)
        state.expectSystemUi()
        try {
            if (video) takeVideo.launch(uri) else takePhoto.launch(uri)
        } catch (e: Exception) {
            captureFile = null
            TempFiles.remove(file)
            state.lastError = "This phone has no camera app Void can use."
        }
    }

    val cameraPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        val video = pendingCamera
        pendingCamera = null
        if (video == null) return@rememberLauncherForActivityResult
        if (granted) launchCamera(video) else state.lastError = "Void needs the camera for that. You can allow it in Settings."
    }

    fun camera(video: Boolean) {
        if (ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            launchCamera(video)
        } else {
            pendingCamera = video
            state.expectSystemUi()
            cameraPermission.launch(Manifest.permission.CAMERA)
        }
    }

    fun startRecording() {
        if (state.activeCall != null) {
            state.lastError = "You can record a voice message once the call ends."
            return
        }
        VoicePlayback.stop()
        if (!recorder.start(scope)) state.lastError = "The microphone isn't available."
    }

    val micPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) startRecording() else state.lastError = "Void needs the microphone for voice messages. You can allow it in Settings."
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surfaceContainer)
            .navigationBarsPadding()
            .imePadding()
            .padding(horizontal = 10.dp, vertical = 8.dp),
        verticalAlignment = Alignment.Bottom,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        if (recorder.isRecording) {
            IconButton(onClick = { recorder.cancel() }, modifier = Modifier.size(40.dp).testTag("discardVoiceButton")) {
                Icon(Icons.Filled.Delete, contentDescription = "Discard the recording", tint = VoidColors.danger)
            }
            Row(
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = 40.dp)
                    .clip(RoundedCornerShape(20.dp))
                    .background(MaterialTheme.colorScheme.surfaceContainerHighest)
                    .padding(horizontal = 14.dp, vertical = 9.dp)
                    .semantics(mergeDescendants = true) {
                        contentDescription = "Recording a voice message, ${Format.duration(recorder.elapsed.toLong())}"
                    },
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Box(Modifier.size(9.dp).alpha(0.4f + recorder.level * 0.6f).clip(CircleShape).background(VoidColors.danger))
                Text(Format.duration(recorder.elapsed.toLong()), style = MaterialTheme.typography.bodyLarge)
                Box(Modifier.weight(1f).height(20.dp), contentAlignment = Alignment.CenterStart) {
                    Box(
                        Modifier
                            .fillMaxWidth(maxOf(0.04f, recorder.level))
                            .height(6.dp)
                            .clip(RoundedCornerShape(3.dp))
                            .background(VoidColors.danger.copy(alpha = 0.35f)),
                    )
                }
            }
            RoundAction(Icons.Filled.ArrowUpward, "Send the voice message", tag = "sendVoiceButton") {
                val recording = recorder.finish() ?: return@RoundAction
                state.sendFile(OutgoingFile(recording, "Voice message.m4a", "audio/mp4"), key)
            }
        } else {
            Box {
                IconButton(
                    onClick = { attachMenu = true },
                    enabled = !preparing,
                    modifier = Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .background(accent.copy(alpha = 0.12f))
                        .testTag("attachButton"),
                ) { Icon(Icons.Filled.Add, contentDescription = "Attach", tint = accent) }
                DropdownMenu(expanded = attachMenu, onDismissRequest = { attachMenu = false }) {
                    DropdownMenuItem(
                        text = { Text("Take a photo") },
                        leadingIcon = { Icon(Icons.Filled.PhotoCamera, null) },
                        onClick = { attachMenu = false; camera(video = false) },
                    )
                    DropdownMenuItem(
                        text = { Text("Record a video") },
                        leadingIcon = { Icon(Icons.Filled.Videocam, null) },
                        onClick = { attachMenu = false; camera(video = true) },
                    )
                    DropdownMenuItem(
                        text = { Text("Photo or video") },
                        leadingIcon = { Icon(Icons.Filled.PhotoLibrary, null) },
                        onClick = {
                            attachMenu = false
                            state.expectSystemUi()
                            pickMedia.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageAndVideo))
                        },
                    )
                    DropdownMenuItem(
                        text = { Text("File") },
                        leadingIcon = { Icon(Icons.Filled.AttachFile, null) },
                        onClick = {
                            attachMenu = false
                            state.expectSystemUi()
                            pickFile.launch(arrayOf("*/*"))
                        },
                    )
                }
            }
            VoidTextField(
                value = draft,
                onValueChange = { draft = it },
                placeholder = if (preparing) "Getting it ready…" else "Message",
                singleLine = false,
                maxLines = 6,
                modifier = Modifier.weight(1f).testTag("messageField"),
            )
            val text = draft.trim()
            if (text.isEmpty()) {
                Box {
                    IconButton(onClick = { cameraMenu = true }, modifier = Modifier.size(40.dp).testTag("composerCameraButton")) {
                        Icon(Icons.Filled.PhotoCamera, contentDescription = "Take a photo or video", tint = accent)
                    }
                    DropdownMenu(expanded = cameraMenu, onDismissRequest = { cameraMenu = false }) {
                        DropdownMenuItem(text = { Text("Take a photo") }, onClick = { cameraMenu = false; camera(video = false) })
                        DropdownMenuItem(text = { Text("Record a video") }, onClick = { cameraMenu = false; camera(video = true) })
                    }
                }
                RoundAction(Icons.Filled.Mic, "Record a voice message", tag = "recordVoiceButton") {
                    if (ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
                        startRecording()
                    } else {
                        state.expectSystemUi()
                        micPermission.launch(Manifest.permission.RECORD_AUDIO)
                    }
                }
            } else {
                // Queued, not sent: the engine holds it until the next
                // scheduled slot, so send timing does not reveal typing timing
                // (FR-MSG-06).
                RoundAction(Icons.Filled.ArrowUpward, "Send", tag = "sendButton") {
                    state.send(key, text)
                    draft = ""
                }
            }
        }
    }
}

/** A round button in the outgoing colours. */
@Composable
private fun RoundAction(icon: androidx.compose.ui.graphics.vector.ImageVector, label: String, tag: String, onClick: () -> Unit) {
    Box(
        modifier = Modifier
            .size(40.dp)
            .clip(CircleShape)
            .background(VoidColors.outgoing)
            .clickable(onClick = onClick)
            .semantics { contentDescription = label }
            .testTag(tag),
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, contentDescription = null, tint = Color.White, modifier = Modifier.size(20.dp))
    }
}

// --- the messages ------------------------------------------------------------------------

private sealed class ListRow(val id: String) {
    class Day(val label: String, id: String) : ListRow(id)
    class Notice(val text: String, id: String) : ListRow(id)
    class Bubble(
        val message: MessageItem,
        val showsFooter: Boolean,
        val showsAuthor: Boolean,
        val gapAbove: Boolean,
    ) : ListRow(message.id)
}

/** Two messages from the same person: both ours, or both from the same author. A notice is nobody's. */
private fun sameSpeaker(a: MessageItem, b: MessageItem): Boolean =
    !a.isNotice && !b.isNotice && a.isMine == b.isMine && a.author?.key == b.author?.key

/** The messages, grouped by day and by sender, newest at the bottom and kept in view. */
@Composable
private fun MessageList(
    state: AppState,
    key: String,
    isGroup: Boolean,
    messages: List<MessageItem>,
    modifier: Modifier = Modifier,
) {
    val rows = remember(messages, isGroup) {
        val out = mutableListOf<ListRow>()
        messages.forEachIndexed { index, message ->
            val previous = messages.getOrNull(index - 1)
            val next = messages.getOrNull(index + 1)
            if (previous == null || !Format.sameDay(previous.timestampSeconds, message.timestampSeconds)) {
                out.add(ListRow.Day(Format.dayHeading(message.timestampSeconds), "day-${message.id}"))
            }
            if (message.isNotice) {
                out.add(ListRow.Notice(message.text, message.id))
            } else {
                val continues = next != null && sameSpeaker(next, message) &&
                    next.timestampSeconds - message.timestampSeconds < 120
                val newSpeaker = previous == null || !sameSpeaker(previous, message)
                out.add(
                    ListRow.Bubble(
                        message,
                        showsFooter = !continues,
                        showsAuthor = isGroup && !message.isMine && newSpeaker,
                        gapAbove = newSpeaker && previous != null,
                    ),
                )
            }
        }
        out.reversed()
    }
    val listState = rememberLazyListState()
    val lastId = messages.lastOrNull()?.id
    LaunchedEffect(lastId) {
        if (rows.isNotEmpty()) listState.animateScrollToItem(0)
    }
    LazyColumn(
        state = listState,
        reverseLayout = true,
        modifier = modifier.fillMaxWidth().testTag("messageList"),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        items(rows, key = { it.id }) { row ->
            when (row) {
                is ListRow.Day -> Text(
                    row.label,
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth().padding(vertical = 12.dp),
                )
                is ListRow.Notice -> NoticeLine(row.text)
                is ListRow.Bubble -> MessageBubble(
                    state = state,
                    key = key,
                    message = row.message,
                    showsFooter = row.showsFooter,
                    showsAuthor = row.showsAuthor,
                    modifier = Modifier.padding(top = if (row.gapAbove) 10.dp else 0.dp),
                )
            }
        }
    }
}

/** A line about the group itself: "Ada added Cal". */
@Composable
private fun NoticeLine(text: String) {
    Box(Modifier.fillMaxWidth().padding(vertical = 8.dp), contentAlignment = Alignment.Center) {
        Text(
            text,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
            modifier = Modifier
                .clip(RoundedCornerShape(50))
                .background(MaterialTheme.colorScheme.surfaceContainerHigh)
                .padding(horizontal = 12.dp, vertical = 5.dp),
        )
    }
}

/** A bubble: rounded, with a tighter corner on the speaker's side for the last message of a run. */
fun bubbleShape(mine: Boolean, tail: Boolean): RoundedCornerShape {
    val big = 20.dp
    val small = if (tail) 6.dp else 20.dp
    return RoundedCornerShape(
        topStart = big,
        topEnd = big,
        bottomEnd = if (mine) small else big,
        bottomStart = if (mine) big else small,
    )
}

@Composable
private fun MessageBubble(
    state: AppState,
    key: String,
    message: MessageItem,
    showsFooter: Boolean,
    showsAuthor: Boolean,
    modifier: Modifier = Modifier,
) {
    val mine = message.isMine
    val shape = bubbleShape(mine, showsFooter)
    val incoming = MaterialTheme.colorScheme.surfaceContainerHighest
    val bubbleBackground = if (mine) Modifier.background(VoidColors.outgoing) else Modifier.background(incoming)
    val textColor = if (mine) Color.White else MaterialTheme.colorScheme.onSurface
    Row(
        modifier = modifier.fillMaxWidth(),
        horizontalArrangement = if (mine) Arrangement.End else Arrangement.Start,
    ) {
        Column(
            modifier = Modifier.padding(start = if (mine) 56.dp else 0.dp, end = if (mine) 0.dp else 56.dp),
            horizontalAlignment = if (mine) Alignment.End else Alignment.Start,
            verticalArrangement = Arrangement.spacedBy(3.dp),
        ) {
            val author = message.author
            if (showsAuthor && author != null) {
                Text(
                    author.name,
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = VoidColors.avatarColors(author.fingerprint)[1],
                    modifier = Modifier.padding(horizontal = 10.dp),
                )
            }
            val attachment = message.attachment
            if (attachment != null) {
                Column(
                    modifier = Modifier.clip(shape).then(bubbleBackground),
                ) {
                    when {
                        attachment.isImage -> AttachmentImageBubble(state, key, message, attachment)
                        attachment.isVideo -> AttachmentVideoBubble(state, key, message, attachment)
                        attachment.isAudio -> VoiceNoteBubble(state, key, message, attachment)
                        else -> AttachmentFileBubble(state, key, message, attachment)
                    }
                    if (message.text.isNotEmpty()) {
                        Text(
                            message.text,
                            color = textColor,
                            modifier = Modifier.widthIn(max = 250.dp).padding(horizontal = 12.dp, vertical = 8.dp),
                        )
                    }
                }
            } else {
                val who = if (mine) "You said: " else "${message.author?.name ?: "They"} said: "
                val delivery = message.delivery.label.takeIf { it.isNotEmpty() }?.let { ". $it" }.orEmpty()
                SelectionContainer {
                    Text(
                        message.text,
                        color = textColor,
                        style = MaterialTheme.typography.bodyLarge,
                        modifier = Modifier
                            .clip(shape)
                            .then(bubbleBackground)
                            .padding(horizontal = 14.dp, vertical = 9.dp)
                            .semantics { contentDescription = who + message.text + delivery },
                    )
                }
            }
            if (showsFooter) MessageFooter(message)
        }
    }
}

@Composable
private fun MessageFooter(message: MessageItem) {
    Row(
        modifier = Modifier.padding(horizontal = 6.dp).padding(bottom = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        val secondary = MaterialTheme.colorScheme.onSurfaceVariant
        Text(Format.time(message.timestampSeconds), fontSize = 11.sp, color = secondary)
        if (message.isMine) {
            val transfer = message.transfer
            if (transfer != null && transfer.upload && transfer.failure == null) {
                Text("· Sending file…", fontSize = 11.sp, color = secondary)
            } else if (message.delivery.label.isNotEmpty()) {
                Text(
                    "· ${message.delivery.label}",
                    fontSize = 11.sp,
                    color = if (message.delivery == DeliveryState.FAILED) VoidColors.warning else secondary,
                )
            }
            val icon = when (message.delivery) {
                DeliveryState.QUEUED -> Icons.Filled.Schedule
                DeliveryState.DEPOSITED -> Icons.Filled.Done
                DeliveryState.COLLECTED, DeliveryState.READ -> Icons.Filled.DoneAll
                DeliveryState.FAILED -> Icons.Filled.ErrorOutline
                else -> null
            }
            if (icon != null) {
                Icon(
                    icon,
                    contentDescription = null,
                    // Ticks in the accent colour only once they have read it (D-051).
                    tint = if (message.delivery == DeliveryState.READ) accent else secondary,
                    modifier = Modifier.size(12.dp),
                )
            }
        }
    }
}

/** A short confirmation shown at the top of a sub-screen, used by several. */
@Composable
fun CheckLine(text: String) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Icon(Icons.Filled.CheckCircle, contentDescription = null, tint = VoidColors.verified, modifier = Modifier.size(20.dp))
        Text(text, style = MaterialTheme.typography.bodyLarge)
    }
}
