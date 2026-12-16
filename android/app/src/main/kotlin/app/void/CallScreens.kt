package app.void

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.SurfaceTexture
import android.media.audiofx.AcousticEchoCanceler
import android.view.TextureView
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.material.icons.filled.Groups
import androidx.compose.material.icons.filled.PersonAdd
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.VolumeDown
import androidx.compose.material.icons.automirrored.filled.VolumeUp
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.CallEnd
import androidx.compose.material.icons.filled.Cameraswitch
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.MicOff
import androidx.compose.material.icons.filled.Videocam
import androidx.compose.material.icons.filled.VideocamOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import kotlinx.coroutines.delay

/*
 * The call screen, voice and video; the incoming-call screen; and the
 * disclosure a user reads before every call — the Kotlin mirror of
 * `ios/Void/CallViews.swift`.
 *
 * FR-UI-03 wants security state in plain language rather than iconography the
 * user has to learn. Two things follow from that here.
 *
 * **The delay is stated, not hidden.** A call over Tor runs about
 * three-quarters of a second each way — measured, see
 * `experiments/onion-call/RESULTS.md`. The mic is open both ways, so this is a
 * call; it is a call with noticeable lag, and a user who is told that adapts
 * while a user who is not assumes the app is broken.
 *
 * **The disclosure text comes from the core.** `CALL_DISCLOSURE` and, for a
 * video call, `VIDEO_CALL_DISCLOSURE` live in `void_proto::call` next to the
 * behaviour they describe, so this file cannot soften them and the Swift one
 * cannot drift from them. They say what a call actually costs — that the other
 * person learns you are online, and that a call's traffic shape is nothing
 * like messaging's — and do not claim location exposure, because media runs
 * over onion services in both directions and that claim would be false.
 */

/** A call waiting on the user reading the disclosure. */
data class PendingCall(
    val fingerprint: ByteArray,
    val isAnswering: Boolean,
    val video: Boolean = false,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PendingCall) return false
        return fingerprint.contentEquals(other.fingerprint) && isAnswering == other.isAnswering &&
            video == other.video
    }

    override fun hashCode(): Int =
        (fingerprint.contentHashCode() * 31 + isAnswering.hashCode()) * 31 + video.hashCode()
}

/** Where a call is in its life. */
enum class CallPhase {
    /** Our onion service is going up. */
    PUBLISHING,

    /** The offer is on its way; waiting for them. */
    RINGING,

    /** They are calling us. */
    INCOMING,

    /** Answered; waiting for the first authenticated audio. */
    CONNECTING,

    /** Audio is flowing. */
    ACTIVE,
}

/** Which end of a call this device is. */
enum class CallRole { CALLER, CALLEE }

/**
 * One call, as the UI needs it. The media secret is deliberately not here: it
 * goes straight from the engine to the media connection and is never part of
 * what a screen can render.
 */
data class CallSession(
    val fingerprint: ByteArray,
    val callId: ByteArray,
    val role: CallRole,
    val phase: CallPhase,
    /** A video call: fixed by the offer, at both ends — or a voice call whose camera was turned on (D-041). */
    val video: Boolean = false,
    /** When the call connected, in milliseconds, for the timer on the call screen. */
    val connectedAtMs: Long? = null,
    /** A group call (D-053): this end hosts it, or was added to one. */
    val group: Boolean = false,
    /** Everyone else on a group call but [fingerprint]: for the host, those it added; otherwise who the host says. */
    val others: List<CallParticipant> = emptyList(),
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is CallSession) return false
        return fingerprint.contentEquals(other.fingerprint) && callId.contentEquals(other.callId) &&
            role == other.role && phase == other.phase && video == other.video &&
            connectedAtMs == other.connectedAtMs && group == other.group && others == other.others
    }

    override fun hashCode(): Int = (fingerprint.contentHashCode() * 31 + callId.contentHashCode()) * 31 + phase.ordinal
}

/** Someone else on a group call (D-053). */
data class CallParticipant(
    val key: String,
    val name: String,
    /** Their media is flowing; until then, they are being rung. */
    val connected: Boolean,
)

private fun hasPermission(context: android.content.Context, permission: String) =
    ContextCompat.checkSelfPermission(context, permission) == PackageManager.PERMISSION_GRANTED

/** A contact's name for the call screens; "them" in a sentence, when there is none. */
private fun callName(state: AppState, fingerprint: ByteArray, inSentence: Boolean = false): String {
    val name = state.conversation(fingerprint.toHex())?.name.orEmpty()
    return name.ifBlank { if (inSentence) "them" else "Unnamed contact" }
}

/** Seconds since [startMs], ticking once a second. */
@Composable
private fun elapsedSeconds(startMs: Long): Long {
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(startMs) {
        while (true) {
            now = System.currentTimeMillis()
            delay(1_000L - now % 1_000L)
        }
    }
    return (now - startMs) / 1_000
}

// --- Everything about a call, one at a time ----------------------------------------------------

/**
 * The disclosure, the incoming-call screen, and the ringing and in-call
 * screen, one at a time; the disclosure comes first, in either direction.
 * Always dark, as a call is on iOS.
 */
@Composable
fun CallContainer(state: AppState) {
    VoidTheme(dark = true) {
        val pending = state.pendingDisclosure
        val call = state.activeCall
        when {
            pending != null -> {
                BackHandler { state.cancelDisclosure() }
                DisclosureHost(state, pending)
            }
            call != null && call.phase == CallPhase.INCOMING -> {
                // Answered or declined with its own buttons, never by accident;
                // back leaves it ringing behind the rest of the app.
                BackHandler { state.isCallMinimized = true }
                IncomingCallScreen(
                    contactName = callName(state, call.fingerprint),
                    fingerprint = call.fingerprint,
                    isVideo = call.video,
                    isGroup = call.group,
                    isVerified = state.conversation(call.fingerprint.toHex())?.trust == TrustState.VERIFIED,
                    onAnswer = { state.requestAnswer() },
                    onDecline = { state.hangUp() },
                )
            }
            call != null -> {
                // Back to the rest of the app; the call carries on.
                BackHandler { state.isCallMinimized = true }
                CallScreen(state, call, callName(state, call.fingerprint))
            }
        }
    }
}

/**
 * The disclosure, and then the microphone — and for a video call the camera —
 * permission: asked for at the moment the user chooses to talk, not at launch
 * for a feature they may never use.
 */
@Composable
private fun DisclosureHost(state: AppState, pending: PendingCall) {
    val context = LocalContext.current
    val current by rememberUpdatedState(pending)
    val request = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { results ->
        val microphone = results[Manifest.permission.RECORD_AUDIO] ?: hasPermission(context, Manifest.permission.RECORD_AUDIO)
        val camera = current.video && (results[Manifest.permission.CAMERA] ?: hasPermission(context, Manifest.permission.CAMERA))
        state.confirmDisclosure(microphoneGranted = microphone, cameraGranted = camera)
    }
    CallDisclosureScreen(
        contactName = callName(state, pending.fingerprint, inSentence = true),
        isAnswering = pending.isAnswering,
        isVideo = pending.video,
        onContinue = {
            val needed = buildList {
                if (!hasPermission(context, Manifest.permission.RECORD_AUDIO)) add(Manifest.permission.RECORD_AUDIO)
                if (pending.video && !hasPermission(context, Manifest.permission.CAMERA)) add(Manifest.permission.CAMERA)
            }
            if (needed.isEmpty()) {
                state.confirmDisclosure(microphoneGranted = true, cameraGranted = pending.video)
            } else {
                state.expectSystemUi()
                request.launch(needed.toTypedArray())
            }
        },
        onCancel = { state.cancelDisclosure() },
    )
}

// --- The call screen ---------------------------------------------------------------------------

@Composable
fun CallScreen(state: AppState, call: CallSession, contactName: String) {
    val context = LocalContext.current
    val video = state.callVideo
    val active = call.phase == CallPhase.ACTIVE
    val showsVideo = active && video != null
    // A video call, or a voice call whose other end can take a switch to video (D-041).
    val offersCamera = call.video || state.canTurnOnVideo
    var showingDetails by remember { mutableStateOf(false) }
    var localOnLeft by remember { mutableStateOf(false) }

    if (call.video && active) KeepScreenOn()

    val cameraPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (state.askingToTurnOnVideo) {
            state.turnOnVideo(granted)
        } else if (granted) {
            state.toggleCamera()
        } else {
            state.lastError = "Void needs the camera for video. You can allow it in Settings."
        }
    }
    val askForCamera = {
        state.expectSystemUi()
        cameraPermission.launch(Manifest.permission.CAMERA)
    }

    Box(
        Modifier
            .fillMaxSize()
            .background(VoidColors.callBackground),
    ) {
        if (showsVideo && state.receivingVideo) {
            val visible = state.remoteVideo.started && !state.remoteVideo.cameraOff
            val alpha by animateFloatAsState(if (visible) 1f else 0f, label = "remote")
            RemoteVideoView(
                video = video,
                quarterTurns = state.remoteRotation,
                modifier = Modifier
                    .fillMaxSize()
                    .graphicsLayer(alpha = alpha)
                    .semantics { contentDescription = "$contactName's camera" }
                    .testTag("remoteVideo"),
            )
            if (!visible) {
                Portrait(
                    call = call,
                    contactName = contactName,
                    subtitle = if (state.remoteVideo.cameraOff) "Camera off" else "Waiting for their picture…",
                )
            }
            Box(
                Modifier
                    .fillMaxSize()
                    .background(Brush.verticalGradient(0f to Color.Black.copy(alpha = 0.55f), 0.5f to Color.Transparent)),
            )
            Box(
                Modifier
                    .fillMaxSize()
                    .background(Brush.verticalGradient(0.5f to Color.Transparent, 1f to Color.Black.copy(alpha = 0.6f))),
            )
        } else {
            Portrait(call = call, contactName = contactName, subtitle = statusLine(call.phase))
        }

        Column(Modifier.fillMaxSize().systemBarsPadding()) {
            CallTopBar(state, call, onDetails = { showingDetails = true })
            if (call.group) GroupParticipants(call, contactName, Modifier.align(Alignment.CenterHorizontally))
            Spacer(Modifier.weight(1f))
            if (active) {
                // Not an apology — an instruction. Users who know about the
                // lag pause for it; users who do not talk over each other and
                // conclude the app is broken.
                Text(
                    "About a second of delay each way — leave a beat before you reply.",
                    style = MaterialTheme.typography.bodySmall,
                    color = Color.White.copy(alpha = 0.75f),
                    textAlign = TextAlign.Center,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 32.dp)
                        .padding(bottom = 18.dp)
                        .testTag("callLatencyExplanation"),
                )
            }
            CallControls(
                state = state,
                call = call,
                offersCamera = offersCamera,
                onCamera = {
                    val turningOn = !state.isCameraOn
                    if (turningOn && state.sendingVideo && !hasPermission(context, Manifest.permission.CAMERA)) {
                        askForCamera()
                    } else {
                        state.toggleCamera()
                    }
                },
                modifier = Modifier.align(Alignment.CenterHorizontally),
            )
        }

        if (showsVideo && state.sendingVideo) {
            LocalPreview(
                video = video,
                cameraOn = state.isCameraOn,
                modifier = Modifier
                    .align(if (localOnLeft) Alignment.TopStart else Alignment.TopEnd)
                    .statusBarsPadding()
                    .padding(top = 62.dp, start = 16.dp, end = 16.dp)
                    .pointerInput(Unit) {
                        var dragged = 0f
                        detectDragGestures(
                            onDragStart = { dragged = 0f },
                            onDragEnd = {
                                if (dragged < -40f) localOnLeft = true
                                if (dragged > 40f) localOnLeft = false
                            },
                        ) { change, amount ->
                            change.consume()
                            dragged += amount.x
                        }
                    },
            )
        }
    }

    if (showingDetails) {
        CallDetailsSheet(state, call, onDismiss = { showingDetails = false })
    }

    if (state.showingAddToCall) {
        AddToCallSheet(state, onDismiss = { state.showingAddToCall = false })
    }

    // D-041: turning the camera on in a voice call costs what a video call
    // costs, so it is said first, in the core's own words.
    if (state.askingToTurnOnVideo) {
        AlertDialog(
            onDismissRequest = { state.askingToTurnOnVideo = false },
            title = { Text("Turn on your camera?") },
            text = {
                Text(
                    VoidCore.callVideoDisclosure(),
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        if (hasPermission(context, Manifest.permission.CAMERA)) state.turnOnVideo(true) else askForCamera()
                    },
                    modifier = Modifier.testTag("turnOnCameraConfirm"),
                ) { Text("Turn on camera") }
            },
            dismissButton = { TextButton(onClick = { state.askingToTurnOnVideo = false }) { Text("Not now") } },
        )
    }
}

@Composable
private fun BoxScope.Portrait(call: CallSession, contactName: String, subtitle: String) {
    Column(
        modifier = Modifier
            .align(Alignment.Center)
            .padding(bottom = 120.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(18.dp),
    ) {
        Box(Modifier.size(220.dp), contentAlignment = Alignment.Center) {
            if (call.phase != CallPhase.ACTIVE) PulsingRings(color = Color.White, modifier = Modifier.size(150.dp))
            Avatar(name = contactName, fingerprint = call.fingerprint, size = 120.dp)
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                contactName,
                style = MaterialTheme.typography.headlineMedium,
                fontWeight = FontWeight.SemiBold,
                color = Color.White,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(horizontal = 24.dp),
            )
            Text(
                subtitle,
                style = MaterialTheme.typography.bodyMedium,
                color = Color.White.copy(alpha = 0.7f),
                textAlign = TextAlign.Center,
                modifier = Modifier.padding(horizontal = 40.dp).testTag("callStatus"),
            )
        }
    }
}

@Composable
private fun CallTopBar(state: AppState, call: CallSession, onDetails: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 16.dp, end = 8.dp, top = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        // Back to the rest of the app; the call carries on, and a bar at the
        // top of every screen brings it back.
        Box(
            modifier = Modifier
                .size(36.dp)
                .clip(CircleShape)
                .background(Color.White.copy(alpha = 0.16f))
                .clickable { state.isCallMinimized = true }
                .semantics { contentDescription = "Back to chats. The call carries on." }
                .testTag("minimizeCallButton"),
            contentAlignment = Alignment.Center,
        ) {
            Icon(Icons.Filled.ExpandMore, contentDescription = null, tint = Color.White)
        }
        Row(
            modifier = Modifier
                .clip(RoundedCornerShape(50))
                .background(Color.White.copy(alpha = 0.16f))
                .padding(horizontal = 12.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Icon(Icons.Filled.Lock, contentDescription = null, tint = Color.White.copy(alpha = 0.85f), modifier = Modifier.size(13.dp))
            Text(
                if (call.video) "Video call over Tor" else "Call over Tor",
                color = Color.White.copy(alpha = 0.85f),
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }
        Spacer(Modifier.weight(1f))
        val connected = call.connectedAtMs
        if (call.phase == CallPhase.ACTIVE && connected != null) {
            Text(
                Format.duration(elapsedSeconds(connected)),
                color = Color.White,
                fontWeight = FontWeight.SemiBold,
                fontFamily = FontFamily.Monospace,
                modifier = Modifier.testTag("callTimer"),
            )
        }
        IconButton(onClick = onDetails, modifier = Modifier.testTag("callDetailsButton")) {
            Icon(Icons.Filled.Info, contentDescription = "Call details", tint = Color.White.copy(alpha = 0.85f))
        }
    }
}

@Composable
private fun CallControls(
    state: AppState,
    call: CallSession,
    offersCamera: Boolean,
    onCamera: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val active = call.phase == CallPhase.ACTIVE
    // With the camera's two controls there are five; at full size they overflow a phone.
    val crowded = active && (offersCamera || state.canAddToCall)
    val size: Dp = if (crowded) 54.dp else 64.dp
    Row(
        modifier = modifier
            .padding(bottom = 26.dp)
            .clip(RoundedCornerShape(50))
            .background(if (active) Color.White.copy(alpha = 0.12f) else Color.Transparent)
            .padding(vertical = 18.dp, horizontal = if (crowded) 16.dp else 26.dp),
        horizontalArrangement = Arrangement.spacedBy(if (crowded) 12.dp else 22.dp),
    ) {
        if (active) {
            // Mute, not push-to-talk: the microphone is open both ways for the
            // whole call. Muting stops the microphone, not the emission —
            // silence frames go out on the same cadence, so a muted call and a
            // talking one are the same shape on the wire.
            CallControl(
                icon = if (state.isMuted) Icons.Filled.MicOff else Icons.Filled.Mic,
                label = if (state.isMuted) "Unmute" else "Mute",
                onClick = { state.mute(!state.isMuted) },
                isOn = state.isMuted,
                diameter = size,
                modifier = Modifier.testTag("muteButton"),
            )
            CallControl(
                icon = if (state.isSpeaker) Icons.AutoMirrored.Filled.VolumeUp else Icons.AutoMirrored.Filled.VolumeDown,
                label = "Speaker",
                onClick = { state.setSpeaker(!state.isSpeaker) },
                isOn = state.isSpeaker,
                diameter = size,
                modifier = Modifier.testTag("speakerButton"),
            )
            if (offersCamera) {
                CallControl(
                    icon = if (state.isCameraOn) Icons.Filled.Videocam else Icons.Filled.VideocamOff,
                    label = if (state.isCameraOn) "Camera" else "Camera off",
                    onClick = onCamera,
                    isOn = !state.isCameraOn,
                    diameter = size,
                    modifier = Modifier.testTag("cameraButton"),
                )
                CallControl(
                    icon = Icons.Filled.Cameraswitch,
                    label = "Flip",
                    onClick = { state.flipCamera() },
                    diameter = size,
                    enabled = state.isCameraOn,
                    modifier = Modifier.testTag("flipCameraButton"),
                )
            }
            if (state.canAddToCall) {
                CallControl(
                    icon = Icons.Filled.PersonAdd,
                    label = "Add",
                    onClick = { state.showingAddToCall = true },
                    diameter = size,
                    modifier = Modifier.testTag("addToCallButton"),
                )
            }
        }
        CallControl(
            icon = Icons.Filled.CallEnd,
            label = if (active) "End" else "Cancel",
            onClick = { state.hangUp() },
            tint = VoidColors.danger,
            diameter = size,
            modifier = Modifier.testTag("endCallButton"),
        )
    }
}

private fun statusLine(phase: CallPhase): String = when (phase) {
    CallPhase.PUBLISHING -> "Setting up a private connection…"
    // Honest about the wait: the offer travels through their mailbox, and that
    // takes up to a minute (D-028).
    CallPhase.RINGING -> "Ringing. It can take up to a minute to reach them."
    CallPhase.INCOMING -> "Incoming"
    CallPhase.CONNECTING -> "Connecting…"
    CallPhase.ACTIVE -> "Connected over Tor"
}

/** What the call is carrying, for anyone who wants to look. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun CallDetailsSheet(state: AppState, call: CallSession, onDismiss: () -> Unit) {
    val sheet = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    @Suppress("UNUSED_VARIABLE")
    val tick = state.statsTick // re-read the counts each second
    val (audio, videoStats) = state.callStats()
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheet) {
        Column(
            modifier = Modifier
                .padding(horizontal = 20.dp)
                .navigationBarsPadding()
                .padding(bottom = 16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Call details", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.weight(1f))
                TextButton(onClick = onDismiss, modifier = Modifier.testTag("callDetailsDone")) { Text("Done") }
            }
            FormSection(header = "Audio") {
                FormRow(
                    title = "Sent",
                    value = "${audio?.sentAudio ?: 0} frames, ${audio?.sentSilence ?: 0} silent",
                    modifier = Modifier.testTag("statsAudioSent"),
                )
                RowDivider()
                FormRow(
                    title = "Received",
                    value = "${audio?.receivedAudio ?: 0} frames, ${audio?.receivedSilence ?: 0} silent",
                    modifier = Modifier.testTag("statsAudioReceived"),
                )
                RowDivider()
                FormRow(
                    title = "Echo cancellation",
                    value = if (AcousticEchoCanceler.isAvailable()) "On" else "Not available here",
                    modifier = Modifier.testTag("statsEcho"),
                )
            }
            if (call.video) {
                FormSection(header = "Video") {
                    FormRow(
                        title = "Sent",
                        value = "${videoStats?.sent ?: 0} frames, ${videoStats?.dropped ?: 0} dropped",
                        modifier = Modifier.testTag("statsVideoSent"),
                    )
                    RowDivider()
                    FormRow(
                        title = "Received",
                        value = "${videoStats?.received ?: 0} frames, ${videoStats?.shown ?: 0} shown",
                        modifier = Modifier.testTag("statsVideoReceived"),
                    )
                }
            }
            FormFooter(
                "Every frame on the wire is the same size whether anyone is talking, and whether the camera " +
                    "is on — so these numbers are visible only here.",
            )
        }
    }
}

// --- Video surfaces ---------------------------------------------------------------------------------

/** The one view the other end's picture is drawn into: the newest, until it goes. */
private object RemoteDisplay {
    var texture: SurfaceTexture? = null
}

/** The other person's picture, upright and filling its space without stretching. */
@Composable
fun RemoteVideoView(video: CallVideo, quarterTurns: Int, modifier: Modifier = Modifier) {
    val turns by rememberUpdatedState(quarterTurns)
    val size = video.remoteSize
    AndroidView(
        modifier = modifier,
        factory = { context ->
            TextureView(context).apply {
                val view = this
                surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                    override fun onSurfaceTextureAvailable(texture: SurfaceTexture, width: Int, height: Int) {
                        RemoteDisplay.texture = texture
                        video.setRemoteSurface(texture)
                        view.setTransform(CallVideo.uprightMatrix(view, turns, video.remoteSize))
                    }

                    override fun onSurfaceTextureSizeChanged(texture: SurfaceTexture, width: Int, height: Int) {
                        view.setTransform(CallVideo.uprightMatrix(view, turns, video.remoteSize))
                    }

                    override fun onSurfaceTextureDestroyed(texture: SurfaceTexture): Boolean {
                        // One picture, two places it can be shown — the call
                        // screen and the small window over the app.
                        if (RemoteDisplay.texture === texture) {
                            RemoteDisplay.texture = null
                            video.setRemoteSurface(null)
                        }
                        return true
                    }

                    override fun onSurfaceTextureUpdated(texture: SurfaceTexture) {}
                }
            }
        },
        update = { view -> view.setTransform(CallVideo.uprightMatrix(view, quarterTurns, size)) },
    )
}

/**
 * This end's own picture, small. The camera draws its preview upright and, for
 * the front camera, mirrored, as a mirror does; what is sent is never mirrored.
 */
@Composable
private fun LocalPreview(video: CallVideo, cameraOn: Boolean, modifier: Modifier = Modifier) {
    val shape = RoundedCornerShape(18.dp)
    Box(
        modifier = modifier
            .size(width = 112.dp, height = 150.dp)
            .shadow(12.dp, shape)
            .clip(shape)
            .background(Color.Black)
            .border(1.dp, Color.White.copy(alpha = 0.25f), shape)
            .semantics { contentDescription = if (cameraOn) "Your camera" else "Your camera is off" }
            .testTag("localVideo"),
        contentAlignment = Alignment.Center,
    ) {
        AndroidView(
            modifier = Modifier.fillMaxSize(),
            factory = { context ->
                TextureView(context).apply {
                    surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                        override fun onSurfaceTextureAvailable(texture: SurfaceTexture, width: Int, height: Int) =
                            video.setPreviewSurface(texture)

                        override fun onSurfaceTextureSizeChanged(texture: SurfaceTexture, width: Int, height: Int) {}

                        override fun onSurfaceTextureDestroyed(texture: SurfaceTexture): Boolean {
                            video.setPreviewSurface(null)
                            return true
                        }

                        override fun onSurfaceTextureUpdated(texture: SurfaceTexture) {}
                    }
                }
            },
        )
        if (!cameraOn) {
            Box(Modifier.fillMaxSize().background(Color.Black.copy(alpha = 0.75f)), contentAlignment = Alignment.Center) {
                Icon(Icons.Filled.VideocamOff, contentDescription = null, tint = Color.White)
            }
        }
    }
}

// --- The call, tucked away ----------------------------------------------------------------------------

/**
 * A bar across the top of the app while a call goes on behind it. Tap it to
 * go back to the call; mute and hang up without going back.
 */
@Composable
fun MinimizedCallBar(state: AppState, call: CallSession) {
    val name = callName(state, call.fingerprint)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(VoidColors.answer)
            .statusBarsPadding()
            .clickable { state.isCallMinimized = false }
            .padding(horizontal = 16.dp, vertical = 7.dp)
            .semantics { contentDescription = "Call with $name. Tap to go back to the call." }
            .testTag("minimizedCallBar"),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Icon(
            if (call.video) Icons.Filled.Videocam else Icons.Filled.Call,
            contentDescription = null,
            tint = Color.White,
            modifier = Modifier.size(16.dp),
        )
        Text(
            name,
            color = Color.White,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        val connected = call.connectedAtMs
        Text(
            when {
                call.phase == CallPhase.ACTIVE && connected != null -> Format.duration(elapsedSeconds(connected))
                call.phase == CallPhase.INCOMING -> "Incoming…"
                call.phase == CallPhase.RINGING -> "Ringing…"
                else -> "Connecting…"
            },
            color = Color.White,
            fontFamily = if (call.phase == CallPhase.ACTIVE) FontFamily.Monospace else null,
        )
        if (call.phase == CallPhase.ACTIVE) {
            SmallRoundButton(
                icon = if (state.isMuted) Icons.Filled.MicOff else Icons.Filled.Mic,
                label = if (state.isMuted) "Unmute" else "Mute",
                background = Color.White.copy(alpha = if (state.isMuted) 0.35f else 0.18f),
                onClick = { state.mute(!state.isMuted) },
            )
        }
        SmallRoundButton(
            icon = Icons.Filled.CallEnd,
            label = "End call",
            background = VoidColors.danger,
            onClick = { state.hangUp() },
            modifier = Modifier.testTag("minimizedEndCallButton"),
        )
    }
}

@Composable
private fun SmallRoundButton(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    label: String,
    background: Color,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Box(
        modifier = modifier
            .size(30.dp)
            .clip(CircleShape)
            .background(background)
            .clickable(onClick = onClick)
            .semantics { contentDescription = label },
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, contentDescription = null, tint = Color.White, modifier = Modifier.size(16.dp))
    }
}

/**
 * Their picture, small, over the app while a video call is tucked away. Drag
 * it to another corner; tap it to go back to the call.
 */
@Composable
fun BoxScope.MinimizedCallVideo(state: AppState) {
    val video = state.callVideo ?: return
    if (!state.isCallMinimized || state.activeCall?.phase != CallPhase.ACTIVE || !state.receivingVideo ||
        !state.remoteVideo.started || state.remoteVideo.cameraOff
    ) {
        return
    }
    var corner by remember { mutableStateOf(Alignment.BottomEnd) }
    val shape = RoundedCornerShape(16.dp)
    RemoteVideoView(
        video = video,
        quarterTurns = state.remoteRotation,
        modifier = Modifier
            .align(corner)
            .padding(start = 14.dp, end = 14.dp, top = 72.dp, bottom = 96.dp)
            .size(width = 108.dp, height = 152.dp)
            .shadow(12.dp, shape)
            .clip(shape)
            .border(1.dp, Color.White.copy(alpha = 0.3f), shape)
            .pointerInput(Unit) { detectTapGestures { state.isCallMinimized = false } }
            .pointerInput(Unit) {
                var dx = 0f
                var dy = 0f
                detectDragGestures(
                    onDragStart = {
                        dx = 0f
                        dy = 0f
                    },
                    onDragEnd = {
                        val left = if (dx < -20f) true else if (dx > 20f) false else corner == Alignment.BottomStart || corner == Alignment.TopStart
                        val up = if (dy < -40f) true else if (dy > 40f) false else corner == Alignment.TopStart || corner == Alignment.TopEnd
                        corner = when {
                            up && left -> Alignment.TopStart
                            up -> Alignment.TopEnd
                            left -> Alignment.BottomStart
                            else -> Alignment.BottomEnd
                        }
                    },
                ) { change, amount ->
                    change.consume()
                    dx += amount.x
                    dy += amount.y
                }
            }
            .semantics { contentDescription = "Their camera. Tap to go back to the call." }
            .testTag("minimizedCallVideo"),
    )
}

// --- The incoming call screen ---------------------------------------------------------------------------

@Composable
fun IncomingCallScreen(
    contactName: String,
    fingerprint: ByteArray,
    isVideo: Boolean,
    isGroup: Boolean = false,
    isVerified: Boolean,
    onAnswer: () -> Unit,
    onDecline: () -> Unit,
) {
    KeepScreenOn()
    Box(
        Modifier
            .fillMaxSize()
            .background(VoidColors.callBackground)
            .systemBarsPadding(),
    ) {
        Column(
            modifier = Modifier.fillMaxSize(),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(22.dp),
        ) {
            Spacer(Modifier.weight(1f))
            Box(Modifier.size(230.dp), contentAlignment = Alignment.Center) {
                PulsingRings(color = accent, modifier = Modifier.size(150.dp))
                Avatar(name = contactName, fingerprint = fingerprint, size = 120.dp)
            }
            Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    contactName,
                    style = MaterialTheme.typography.headlineLarge,
                    fontWeight = FontWeight.SemiBold,
                    color = Color.White,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(horizontal = 24.dp),
                )
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Icon(
                        if (isGroup) Icons.Filled.Groups else if (isVideo) Icons.Filled.Videocam else Icons.Filled.Call,
                        contentDescription = null,
                        tint = Color.White.copy(alpha = 0.75f),
                        modifier = Modifier.size(16.dp),
                    )
                    Text(
                        (if (isGroup) "Void group " else "Void ") + (if (isVideo) "video call" else "call"),
                        color = Color.White.copy(alpha = 0.75f),
                        fontWeight = FontWeight.Medium,
                    )
                }
                // FR-UI-03: the trust state is a sentence, not a badge. An
                // unverified contact on a call is worth saying out loud,
                // because voice feels like proof of identity and is not.
                Text(
                    when {
                        isVerified -> "You've checked their security code."
                        isVideo -> "You haven't checked their security code yet. A face and a voice can both be imitated."
                        else -> "You haven't checked their security code yet. A voice can be imitated."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = Color.White.copy(alpha = if (isVerified) 0.6f else 0.9f),
                    textAlign = TextAlign.Center,
                    modifier = Modifier
                        .padding(horizontal = 36.dp)
                        .padding(top = 6.dp)
                        .testTag("incomingCallTrustNote"),
                )
            }
            Spacer(Modifier.weight(1f))
            Row(horizontalArrangement = Arrangement.spacedBy(70.dp), modifier = Modifier.padding(bottom = 48.dp)) {
                CallControl(
                    icon = Icons.Filled.CallEnd,
                    label = "Decline",
                    onClick = onDecline,
                    tint = VoidColors.danger,
                    diameter = 74.dp,
                    modifier = Modifier.testTag("declineCallButton"),
                )
                CallControl(
                    icon = if (isVideo) Icons.Filled.Videocam else Icons.Filled.Call,
                    label = "Answer",
                    onClick = onAnswer,
                    tint = VoidColors.answer,
                    diameter = 74.dp,
                    modifier = Modifier.testTag("answerCallButton"),
                )
            }
        }
    }
}

// --- The disclosure ----------------------------------------------------------------------------------

/**
 * Shown before a call connects — placing one or answering one.
 *
 * The body is the core's [VoidCore.textCallDisclosure], and for a video call
 * [VoidCore.callVideoDisclosure] after it, fetched rather than retyped so
 * neither can be softened here. Per non-negotiable #8 the option states its
 * cost, and per FR-UI-03 it does so in sentences rather than a warning
 * triangle nobody reads.
 *
 * The confirming button is not "OK". Someone who has read this is agreeing to
 * something specific, so the button says what.
 */
@Composable
fun CallDisclosureScreen(
    contactName: String,
    isAnswering: Boolean,
    isVideo: Boolean,
    onContinue: () -> Unit,
    onCancel: () -> Unit,
) {
    Box(
        Modifier
            .fillMaxSize()
            .background(VoidColors.callBackground)
            .systemBarsPadding(),
    ) {
        Column(
            modifier = Modifier.fillMaxSize().padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp),
        ) {
            Row(
                modifier = Modifier.padding(top = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Box(
                    Modifier
                        .size(52.dp)
                        .background(accent.copy(alpha = 0.18f), CircleShape),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        if (isVideo) Icons.Filled.Videocam else Icons.Filled.Call,
                        contentDescription = null,
                        tint = accent,
                        modifier = Modifier.size(26.dp),
                    )
                }
                Text(
                    if (isAnswering) "Before you answer" else "Before you call",
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = Color.White,
                )
            }
            Column(Modifier.weight(1f).verticalScroll(rememberScrollState())) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(Color.White.copy(alpha = 0.07f), RoundedCornerShape(20.dp))
                        .padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    Text(
                        VoidCore.textCallDisclosure(),
                        style = MaterialTheme.typography.bodyLarge,
                        color = Color.White.copy(alpha = 0.88f),
                        modifier = Modifier.testTag("callDisclosureText"),
                    )
                    if (isVideo) {
                        Text(
                            VoidCore.callVideoDisclosure(),
                            style = MaterialTheme.typography.bodyLarge,
                            color = Color.White.copy(alpha = 0.88f),
                            modifier = Modifier.testTag("videoCallDisclosureText"),
                        )
                    }
                }
            }
            Text(
                if (isAnswering) "Answering tells $contactName you're here." else "Calling tells $contactName you're here.",
                style = MaterialTheme.typography.bodySmall,
                color = Color.White.copy(alpha = 0.6f),
            )
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                PrimaryButton(
                    text = if (isAnswering) "Answer anyway" else if (isVideo) "Start video call" else "Call anyway",
                    onClick = onContinue,
                    modifier = Modifier.testTag("callDisclosureContinue"),
                )
                TextButton(
                    onClick = onCancel,
                    modifier = Modifier.fillMaxWidth().height(52.dp).testTag("callDisclosureCancel"),
                ) {
                    Text("Not now", color = Color.White.copy(alpha = 0.85f), fontWeight = FontWeight.SemiBold, fontSize = 17.sp)
                }
            }
        }
    }
}

/** Who else is on a group call (D-053), under the top bar. */
@Composable
private fun GroupParticipants(call: CallSession, contactName: String, modifier: Modifier = Modifier) {
    val first = if (call.role == CallRole.CALLEE) "$contactName (hosting)" else contactName
    val names = listOf(first) + call.others.map { if (it.connected) it.name else "${it.name} (ringing)" }
    Column(
        modifier = modifier
            .padding(top = 10.dp, start = 24.dp, end = 24.dp)
            .clip(RoundedCornerShape(14.dp))
            .background(Color.White.copy(alpha = 0.12f))
            .padding(horizontal = 14.dp, vertical = 8.dp)
            .testTag("callParticipants"),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            "Group call · ${names.size + 1} people",
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            color = Color.White.copy(alpha = 0.9f),
        )
        Text(
            names.joinToString(", "),
            style = MaterialTheme.typography.bodySmall,
            color = Color.White.copy(alpha = 0.9f),
            textAlign = TextAlign.Center,
            maxLines = 3,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/**
 * Pick someone to add to the call this end hosts (D-053). The host carries
 * everyone's media, so it says how many more the call can take.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AddToCallSheet(state: AppState, onDismiss: () -> Unit) {
    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(Modifier.fillMaxWidth().padding(bottom = 24.dp)) {
            Text(
                "Add to call",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.padding(horizontal = 24.dp, vertical = 8.dp),
            )
            val people = state.addableToCall
            if (people.isEmpty()) {
                Text(
                    "Everyone you could add is already on the call.",
                    modifier = Modifier.padding(horizontal = 24.dp, vertical = 12.dp),
                )
            }
            people.forEach { person ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { state.addToCall(person.id) }
                        .padding(horizontal = 24.dp, vertical = 10.dp)
                        .testTag("addToCall-${person.displayName}"),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Avatar(name = person.displayName, fingerprint = person.id, size = 36.dp)
                    Text(person.displayName)
                }
            }
            val video = if (state.activeCall?.video == true) " and video" else ""
            Text(
                "Room for ${state.callRoom} more. Everyone's audio$video goes through your phone, so you carry " +
                    "the call: if you hang up, it ends for everyone. Each person you add sees the others' names " +
                    "as you have them.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 24.dp, vertical = 12.dp),
            )
        }
    }
}
