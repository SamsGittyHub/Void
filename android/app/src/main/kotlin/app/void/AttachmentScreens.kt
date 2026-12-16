package app.void

import android.graphics.SurfaceTexture
import android.media.MediaMetadataRetriever
import android.media.MediaPlayer
import android.view.Surface
import android.view.TextureView
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Archive
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.automirrored.filled.Article
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.GraphicEq
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.automirrored.filled.InsertDriveFile
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.LocationOff
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Movie
import androidx.compose.material.icons.automirrored.filled.OpenInNew
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PictureAsPdf
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Slideshow
import androidx.compose.material.icons.filled.TableChart
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import kotlin.math.max
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/*
 * Files in a conversation: the bubbles that show them, the screens that open
 * them, and the one that sends them (D-032) — the mirror of iOS's
 * `AttachmentViews.swift`.
 *
 * A photo from the library carries its metadata — where it was taken, often to
 * a few metres, and on what. Void re-encodes every photo it sends from its
 * pixels alone, so none of that leaves the phone, and the send screen says so.
 * A file sent as a file is sent as it is, and the screen says that too.
 */

/** Width over height, kept sensible for a bubble. */
val AttachmentInfo.aspectRatio: Float
    get() = if (width > 0 && height > 0) width.toFloat() / height else 4f / 3f

val AttachmentInfo.sizeDescription: String get() = Format.size(size)

val AttachmentInfo.typeLabel: String get() = Format.typeLabel(name, mime)

/** An icon for what kind of file it is. */
fun fileIcon(name: String, mime: String): ImageVector {
    val ext = name.substringAfterLast('.', "").lowercase()
    return when {
        mime.startsWith("video/") -> Icons.Filled.Movie
        mime.startsWith("audio/") -> Icons.Filled.GraphicEq
        mime.startsWith("image/") -> Icons.Filled.Image
        mime == "application/pdf" || ext == "pdf" -> Icons.Filled.PictureAsPdf
        ext in setOf("zip", "rar", "7z", "gz", "tar") || mime.contains("zip") -> Icons.Filled.Archive
        ext in setOf("xls", "xlsx", "csv", "ods", "numbers") || mime.contains("spreadsheet") -> Icons.Filled.TableChart
        ext in setOf("ppt", "pptx", "odp", "key") || mime.contains("presentation") -> Icons.Filled.Slideshow
        mime.startsWith("text/") || ext in setOf("txt", "md", "rtf", "doc", "docx", "odt", "pages") -> Icons.AutoMirrored.Filled.Article
        else -> Icons.AutoMirrored.Filled.InsertDriveFile
    }
}

// --- in a bubble -----------------------------------------------------------------

/** A photo: the picture once it is here, its progress while it moves, and a way to fetch it if it was too large to fetch unasked. */
@Composable
fun AttachmentImageBubble(state: AppState, key: String, message: MessageItem, attachment: AttachmentInfo) {
    val nav = LocalNavigator.current
    var image by remember(attachment.key) { mutableStateOf(Thumbnails.cached("${attachment.key}:1280")) }
    LaunchedEffect(attachment.key, attachment.isLocal) {
        if (attachment.isLocal && image == null && attachment.id.isNotEmpty()) {
            image = Thumbnails.image(state, attachment)
        }
    }
    val width = if (attachment.aspectRatio >= 1) 250.dp else 200.dp
    val height = width / attachment.aspectRatio.coerceIn(0.5f, 2f)
    val shown = describeTransfer(message, loaded = image != null)
    Box(
        modifier = Modifier
            .size(width, height)
            .clickable(enabled = image != null) { nav.push(Route.ViewImage(attachment)) }
            .semantics {
                contentDescription = if (message.isMine) "Photo you sent" else "Photo"
                stateDescription = shown
            }
            .testTag("attachmentPhoto"),
        contentAlignment = Alignment.Center,
    ) {
        val picture = image
        if (picture != null) {
            Image(picture, contentDescription = null, contentScale = ContentScale.Crop, modifier = Modifier.fillMaxSize())
        } else {
            Placeholder(attachment, key, alpha = 0.35f)
            Icon(Icons.Filled.Image, contentDescription = null, tint = Color.White.copy(alpha = 0.8f), modifier = Modifier.size(32.dp))
        }
        TransferOverlay(state, key, message, attachment, onMedia = true)
    }
}

/** Where a file is, in words: for TalkBack, and for tests that wait on it. */
private fun describeTransfer(message: MessageItem, loaded: Boolean): String {
    val transfer = message.transfer
    val shown = when {
        transfer == null -> if (loaded) "loaded" else "not loaded"
        transfer.failure != null -> "failed"
        else -> "${if (transfer.upload) "sending" else "downloading"} ${(transfer.fraction * 100).toInt()} percent"
    }
    val delivery = if (message.isMine && message.transfer == null) message.delivery.label else ""
    return if (delivery.isEmpty()) shown else "$shown, $delivery"
}

@Composable
private fun Placeholder(attachment: AttachmentInfo, key: String, alpha: Float) {
    val seed = if (attachment.id.isEmpty()) key.fromHex() else attachment.id
    Box(
        Modifier
            .fillMaxSize()
            .background(Brush.linearGradient(VoidColors.avatarColors(seed).map { it.copy(alpha = alpha) })),
    )
}

/** A video: its first frame once it is here, a play mark, its progress. */
@Composable
fun AttachmentVideoBubble(state: AppState, key: String, message: MessageItem, attachment: AttachmentInfo) {
    val nav = LocalNavigator.current
    var thumbnail by remember(attachment.key) { mutableStateOf(Thumbnails.cached("${attachment.key}:video")) }
    LaunchedEffect(attachment.key, attachment.isLocal) {
        if (attachment.isLocal && thumbnail == null && attachment.id.isNotEmpty()) {
            thumbnail = Thumbnails.video(state, attachment)
        }
    }
    val width = if (attachment.aspectRatio >= 1) 250.dp else 200.dp
    val height = width / attachment.aspectRatio.coerceIn(0.5f, 2f)
    val playable = attachment.isLocal && message.transfer == null && attachment.id.isNotEmpty()
    Box(
        modifier = Modifier
            .size(width, height)
            .clickable(enabled = playable) { nav.push(Route.PlayVideo(attachment)) }
            .semantics {
                contentDescription = (if (message.isMine) "Video you sent, " else "Video, ") + attachment.sizeDescription
            }
            .testTag("attachmentVideo"),
        contentAlignment = Alignment.Center,
    ) {
        val frame = thumbnail
        if (frame != null) {
            Image(frame, contentDescription = null, contentScale = ContentScale.Crop, modifier = Modifier.fillMaxSize())
        } else {
            Placeholder(attachment, key, alpha = 0.4f)
        }
        if (playable) {
            Box(
                Modifier.size(54.dp).clip(CircleShape).background(Color.Black.copy(alpha = 0.45f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(Icons.Filled.PlayArrow, contentDescription = null, tint = Color.White, modifier = Modifier.size(30.dp))
            }
        }
        TransferOverlay(state, key, message, attachment, onMedia = true)
    }
}

/** A voice message: play and pause, how far along, how long. Plays from the sealed copy's bytes in memory. */
@Composable
fun VoiceNoteBubble(state: AppState, key: String, message: MessageItem, attachment: AttachmentInfo) {
    val scope = rememberCoroutineScope()
    val playing = VoicePlayback.playing == attachment.key
    val tint = if (message.isMine) Color.White else accent
    val duration = VoicePlayback.durations[attachment.key]
    LaunchedEffect(attachment.key, attachment.isLocal) {
        if (attachment.isLocal && attachment.id.isNotEmpty() && duration == null) {
            val data = state.attachmentData(attachment) ?: return@LaunchedEffect
            withContext(Dispatchers.IO) { VoicePlayback.noteDuration(attachment.key, data) }
        }
    }
    val label = when {
        duration == null -> if (attachment.isLocal) "Voice message" else "Voice message · ${attachment.sizeDescription}"
        playing -> "${Format.duration((duration * VoicePlayback.progress).toLong())} / ${Format.duration(duration.toLong())}"
        else -> Format.duration(duration.toLong())
    }
    Row(
        modifier = Modifier
            .width(240.dp)
            .padding(horizontal = 12.dp, vertical = 10.dp)
            .semantics(mergeDescendants = true) {
                contentDescription = if (message.isMine) "Voice message you sent" else "Voice message"
                stateDescription = label
            },
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (message.transfer != null || !attachment.isLocal) {
            Box(Modifier.size(40.dp), contentAlignment = Alignment.Center) {
                TransferOverlay(state, key, message, attachment, onMedia = false)
            }
        } else {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(CircleShape)
                    .background(if (message.isMine) Color.White else accent)
                    .clickable {
                        if (state.activeCall != null) {
                            state.lastError = "Voice messages play once the call ends."
                        } else {
                            scope.launch {
                                val data = state.attachmentData(attachment) ?: return@launch
                                VoicePlayback.toggle(attachment.key, data, scope)
                            }
                        }
                    }
                    .semantics { contentDescription = if (playing) "Pause" else "Play voice message" }
                    .testTag("voiceNotePlay"),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    if (playing) Icons.Filled.Pause else Icons.Filled.PlayArrow,
                    contentDescription = null,
                    tint = if (message.isMine) accent else Color.White,
                    modifier = Modifier.size(22.dp),
                )
            }
        }
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Waveform(
                seed = if (attachment.id.isEmpty()) key.fromHex() else attachment.id,
                progress = if (playing) VoicePlayback.progress else 0f,
                tint = tint,
                modifier = Modifier.fillMaxWidth().height(22.dp),
            )
            Text(label, fontSize = 12.sp, color = (if (message.isMine) Color.White else MaterialTheme.colorScheme.onSurface).copy(alpha = 0.8f))
        }
    }
}

/**
 * A row of bars that stands for a voice message — the same shape every time
 * for the same message — filling as it plays. Not the recording's real
 * loudness: that would have to travel with it, and say more than it needs to.
 */
@Composable
fun Waveform(seed: ByteArray, progress: Float, tint: Color, modifier: Modifier = Modifier) {
    Canvas(modifier) {
        val count = 28
        val spacing = 2.dp.toPx()
        val barWidth = max(1f, (size.width - spacing * (count - 1)) / count)
        for (index in 0 until count) {
            val fraction = if (seed.isEmpty()) {
                0.5f
            } else {
                val byte = (seed[index % seed.size].toInt() and 0xff) xor ((index * 37) and 0xff)
                0.25f + (byte % 75) / 100f
            }
            val barHeight = size.height * fraction
            val filled = index.toFloat() / count < progress
            drawRoundRect(
                color = tint.copy(alpha = if (filled) 1f else 0.4f),
                topLeft = Offset(index * (barWidth + spacing), (size.height - barHeight) / 2),
                size = Size(barWidth, barHeight),
                cornerRadius = CornerRadius(barWidth / 2, barWidth / 2),
            )
        }
    }
}

/** Any other file: an icon, its name and size, and its progress. */
@Composable
fun AttachmentFileBubble(state: AppState, key: String, message: MessageItem, attachment: AttachmentInfo) {
    val nav = LocalNavigator.current
    val content = if (message.isMine) Color.White else MaterialTheme.colorScheme.onSurface
    val openable = attachment.isLocal && message.transfer == null && attachment.id.isNotEmpty()
    Row(
        modifier = Modifier
            .width(250.dp)
            .clickable(enabled = openable) { nav.push(Route.ViewFile(attachment)) }
            .padding(12.dp)
            .semantics(mergeDescendants = true) {
                contentDescription = "File ${attachment.name}, ${attachment.sizeDescription}"
            }
            .testTag("attachmentFile"),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Box(
            Modifier
                .size(44.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(if (message.isMine) Color.White.copy(alpha = 0.22f) else accent.copy(alpha = 0.14f)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(fileIcon(attachment.name, attachment.mime), contentDescription = null, tint = if (message.isMine) Color.White else accent)
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(
                attachment.name,
                color = content,
                style = MaterialTheme.typography.titleSmall,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            Text("${attachment.sizeDescription} · ${attachment.typeLabel}", color = content.copy(alpha = 0.75f), fontSize = 12.sp)
        }
        TransferOverlay(state, key, message, attachment, onMedia = false)
    }
}

/** Progress, failure, or the button that fetches a file — whatever a bubble needs over or beside its file. */
@Composable
private fun TransferOverlay(state: AppState, key: String, message: MessageItem, attachment: AttachmentInfo, onMedia: Boolean) {
    val transfer = message.transfer
    if (transfer != null) {
        val failure = transfer.failure
        if (failure != null) {
            Column(
                modifier = Modifier
                    .then(if (onMedia) Modifier.clip(RoundedCornerShape(12.dp)).background(Color.Black.copy(alpha = 0.45f)) else Modifier)
                    .padding(8.dp)
                    .semantics(mergeDescendants = true) { contentDescription = failure },
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Icon(Icons.Filled.ErrorOutline, contentDescription = null, tint = VoidColors.warning)
                if (onMedia) {
                    Text(failure, fontSize = 11.sp, color = Color.White, textAlign = TextAlign.Center, modifier = Modifier.widthIn(max = 200.dp))
                }
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    SmallAction("Retry", Color.White.takeIf { onMedia || message.isMine } ?: accent) {
                        if (transfer.upload) state.retryUpload(message.id) else state.download(attachment, key)
                    }
                    if (transfer.upload) {
                        SmallAction("Discard", VoidColors.danger) { state.discardUpload(message.id) }
                    }
                }
            }
        } else {
            ProgressRing(
                fraction = transfer.fraction,
                upload = transfer.upload,
                tint = if (onMedia || message.isMine) Color.White else accent,
                backdrop = onMedia,
                modifier = Modifier.semantics {
                    contentDescription = (if (transfer.upload) "Sending, " else "Downloading, ") + "${(transfer.fraction * 100).toInt()} percent"
                },
            )
        }
    } else if (!attachment.isLocal && !message.isMine) {
        Row(
            modifier = Modifier
                .then(
                    if (onMedia) Modifier.clip(RoundedCornerShape(50)).background(Color.Black.copy(alpha = 0.4f)).padding(horizontal = 12.dp, vertical = 8.dp) else Modifier,
                )
                .clickable { state.download(attachment, key) }
                .semantics(mergeDescendants = true) { contentDescription = "Download, ${attachment.sizeDescription}" }
                .testTag("downloadButton"),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            val tint = if (onMedia) Color.White else accent
            Icon(Icons.Filled.Download, contentDescription = null, tint = tint, modifier = Modifier.size(18.dp))
            Text(if (onMedia) attachment.sizeDescription else "Download", color = tint, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
private fun SmallAction(label: String, tint: Color, onClick: () -> Unit) {
    Text(
        label,
        color = tint,
        fontSize = 12.sp,
        fontWeight = FontWeight.SemiBold,
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .background(tint.copy(alpha = 0.16f))
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 5.dp),
    )
}

/** A ring that fills as a file moves, with its direction in the middle. */
@Composable
fun ProgressRing(fraction: Float, upload: Boolean, tint: Color, backdrop: Boolean, modifier: Modifier = Modifier) {
    Box(modifier.size(40.dp), contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            if (backdrop) drawCircle(Color.Black.copy(alpha = 0.35f))
            val stroke = 3.dp.toPx()
            drawCircle(tint.copy(alpha = 0.25f), radius = size.minDimension / 2 - stroke / 2, style = Stroke(stroke))
            drawArc(
                color = tint,
                startAngle = -90f,
                sweepAngle = 360f * max(0.03f, fraction),
                useCenter = false,
                topLeft = Offset(stroke / 2, stroke / 2),
                size = Size(size.width - stroke, size.height - stroke),
                style = Stroke(stroke, cap = StrokeCap.Round),
            )
        }
        Icon(
            if (upload) Icons.Filled.ArrowUpward else Icons.Filled.ArrowDownward,
            contentDescription = null,
            tint = tint,
            modifier = Modifier.size(16.dp),
        )
    }
}

// --- opening ----------------------------------------------------------------------------

/** A photo, full screen: pinch or double-tap to zoom, share, done. */
@Composable
fun ImageViewerScreen(state: AppState, route: Route.ViewImage) {
    val nav = LocalNavigator.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val attachment = route.attachment
    var image by remember { mutableStateOf<ImageBitmap?>(null) }
    var failed by remember { mutableStateOf(false) }
    var scale by remember { mutableFloatStateOf(1f) }
    var offset by remember { mutableStateOf(Offset.Zero) }
    LaunchedEffect(attachment.key) {
        image = Thumbnails.image(state, attachment, maxPixels = 2048)
        failed = image == null
    }
    VoidScreen(
        title = "",
        onBack = { nav.close(route) },
        backLabel = "Done",
        background = Color.Black,
        actions = {
            IconButton(onClick = {
                scope.launch {
                    val file = state.exportAttachment(attachment) ?: return@launch
                    state.expectSystemUi()
                    FileHandoff.share(context, file, attachment.mime)
                }
            }) { Icon(Icons.Filled.Share, contentDescription = "Share", tint = Color.White) }
        },
    ) {
        Box(Modifier.fillMaxSize().navigationBarsPadding(), contentAlignment = Alignment.Center) {
            val picture = image
            when {
                picture != null -> Image(
                    picture,
                    contentDescription = "Photo",
                    contentScale = ContentScale.Fit,
                    modifier = Modifier
                        .fillMaxSize()
                        .pointerInput(Unit) {
                            detectTransformGestures { _, pan, zoom, _ ->
                                scale = (scale * zoom).coerceIn(1f, 5f)
                                offset = if (scale == 1f) Offset.Zero else offset + pan
                            }
                        }
                        .pointerInput(Unit) {
                            detectTapGestures(onDoubleTap = {
                                scale = if (scale > 1f) 1f else 2.5f
                                offset = Offset.Zero
                            })
                        }
                        .graphicsLayer(scaleX = scale, scaleY = scale, translationX = offset.x, translationY = offset.y),
                )
                failed -> Text("This photo couldn't be opened.", color = Color.White)
                else -> CircularProgressIndicator(color = Color.White)
            }
        }
    }
}

/**
 * A video, played from the sealed copy's bytes in memory: nothing is written
 * out in the clear to watch it.
 */
@Composable
fun VideoPlayerScreen(state: AppState, route: Route.PlayVideo) {
    val nav = LocalNavigator.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val attachment = route.attachment
    var bytes by remember { mutableStateOf<ByteArray?>(null) }
    var failed by remember { mutableStateOf(false) }
    var playing by remember { mutableStateOf(false) }
    var progress by remember { mutableFloatStateOf(0f) }
    var aspect by remember { mutableFloatStateOf(attachment.aspectRatio) }
    val player = remember { MediaPlayer() }
    var surface by remember { mutableStateOf<Surface?>(null) }
    var prepared by remember { mutableStateOf(false) }

    LaunchedEffect(attachment.key) {
        VoicePlayback.stop()
        bytes = state.attachmentData(attachment)
        failed = bytes == null
    }
    LaunchedEffect(bytes, surface) {
        val data = bytes ?: return@LaunchedEffect
        val target = surface ?: return@LaunchedEffect
        if (prepared) {
            player.setSurface(target)
            return@LaunchedEffect
        }
        try {
            player.setDataSource(ByteMediaSource(data))
            player.setSurface(target)
            player.setOnVideoSizeChangedListener { _, width, height ->
                if (width > 0 && height > 0 && attachment.width <= 0) aspect = width.toFloat() / height
            }
            player.setOnCompletionListener {
                playing = false
                progress = 1f
            }
            withContext(Dispatchers.IO) { player.prepare() }
            prepared = true
            player.start()
            playing = true
        } catch (e: Exception) {
            failed = true
        }
    }
    LaunchedEffect(prepared) {
        while (isActive && prepared) {
            val total = runCatching { player.duration }.getOrDefault(0)
            if (total > 0 && playing) progress = runCatching { player.currentPosition.toFloat() / total }.getOrDefault(0f)
            delay(200)
        }
    }
    DisposableEffect(Unit) {
        onDispose {
            runCatching { player.stop() }
            player.release()
            surface?.release()
        }
    }

    VoidScreen(
        title = "",
        onBack = { nav.close(route) },
        backLabel = "Done",
        background = Color.Black,
        actions = {
            IconButton(onClick = {
                scope.launch {
                    val file = state.exportAttachment(attachment) ?: return@launch
                    state.expectSystemUi()
                    FileHandoff.share(context, file, attachment.mime)
                }
            }) { Icon(Icons.Filled.Share, contentDescription = "Share", tint = Color.White) }
        },
    ) {
        Column(Modifier.fillMaxSize().navigationBarsPadding(), verticalArrangement = Arrangement.Center) {
            Box(Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                when {
                    failed -> Text("This video couldn't be played.", color = Color.White)
                    else -> {
                        AndroidView(
                            factory = { ctx ->
                                TextureView(ctx).apply {
                                    surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                                        override fun onSurfaceTextureAvailable(texture: SurfaceTexture, w: Int, h: Int) {
                                            surface = Surface(texture)
                                        }

                                        override fun onSurfaceTextureSizeChanged(texture: SurfaceTexture, w: Int, h: Int) {}
                                        override fun onSurfaceTextureDestroyed(texture: SurfaceTexture): Boolean {
                                            runCatching { player.setSurface(null) }
                                            surface?.release()
                                            surface = null
                                            return true
                                        }

                                        override fun onSurfaceTextureUpdated(texture: SurfaceTexture) {}
                                    }
                                }
                            },
                            modifier = Modifier
                                .fillMaxWidth()
                                .aspectRatio(aspect.coerceIn(0.3f, 3f), matchHeightConstraintsFirst = aspect < 1f)
                                .pointerInput(Unit) {
                                    detectTapGestures {
                                        if (!prepared) return@detectTapGestures
                                        if (player.isPlaying) {
                                            player.pause()
                                            playing = false
                                        } else {
                                            if (progress >= 1f) player.seekTo(0)
                                            player.start()
                                            playing = true
                                        }
                                    }
                                }
                                .semantics { contentDescription = if (playing) "Video, playing. Tap to pause" else "Video, paused. Tap to play" },
                        )
                        if (!prepared) CircularProgressIndicator(color = Color.White)
                        if (prepared && !playing) {
                            Box(
                                Modifier.size(64.dp).clip(CircleShape).background(Color.Black.copy(alpha = 0.45f)),
                                contentAlignment = Alignment.Center,
                            ) { Icon(Icons.Filled.PlayArrow, contentDescription = null, tint = Color.White, modifier = Modifier.size(36.dp)) }
                        }
                    }
                }
            }
            LinearProgressIndicator(
                progress = { progress },
                color = Color.White,
                trackColor = Color.White.copy(alpha = 0.25f),
                modifier = Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 20.dp),
            )
        }
    }
}

/**
 * Any other file. Void cannot show it itself; opening or sharing it hands
 * another app a plain copy, which Void removes again when the user is back.
 */
@Composable
fun FileViewerScreen(state: AppState, route: Route.ViewFile) {
    val nav = LocalNavigator.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val attachment = route.attachment
    var working by remember { mutableStateOf(false) }

    fun handOff(open: Boolean) {
        working = true
        scope.launch {
            val file = state.exportAttachment(attachment)
            working = false
            if (file == null) {
                state.lastError = "This file couldn't be opened."
                return@launch
            }
            state.expectSystemUi()
            if (open) {
                if (!FileHandoff.open(context, file, attachment.mime)) {
                    state.lastError = "No app on this phone opens this kind of file. You can share it instead."
                }
            } else {
                FileHandoff.share(context, file, attachment.mime)
            }
        }
    }

    FormScreen(title = attachment.name, onBack = { nav.close(route) }, backLabel = "Done") {
        Column(Modifier.fillMaxWidth().padding(top = 20.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            HeroIcon(fileIcon(attachment.name, attachment.mime))
            Spacer(Modifier.height(14.dp))
            Text(attachment.name, style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center)
            Text(
                "${attachment.sizeDescription} · ${attachment.typeLabel}",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        FormSection(
            footer = "Opening or sharing it gives that app a plain copy of the file, outside Void's encryption. " +
                "Void removes its own copy when you come back.",
        ) {
            FormRow("Open in another app", icon = Icons.AutoMirrored.Filled.OpenInNew, enabled = !working, onClick = { handOff(open = true) })
            RowDivider()
            FormRow("Share", icon = Icons.Filled.Share, enabled = !working, onClick = { handOff(open = false) })
        }
        if (working) {
            Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
        }
    }
}

// --- sending ------------------------------------------------------------------------------

/** What the user is about to send: a preview, an optional caption, and what sending it reveals — said before, not after. */
@Composable
fun SendFileScreen(state: AppState, route: Route.SendFile) {
    val nav = LocalNavigator.current
    val file = route.file
    val isVideo = file.mime.startsWith("video/")
    var caption by remember { mutableStateOf("") }
    var preview by remember { mutableStateOf<ImageBitmap?>(null) }
    val conversation = state.conversation(route.key)
    val contactName = if (conversation?.isGroup == true) "the group" else conversation?.displayName ?: "them"

    LaunchedEffect(file.file) {
        preview = withContext(Dispatchers.IO) {
            runCatching {
                when {
                    route.isPhoto -> Images.decode(file.file.readBytes(), 1200)?.asImageBitmap()
                    isVideo -> MediaMetadataRetriever().let { retriever ->
                        try {
                            retriever.setDataSource(file.file.path)
                            retriever.getScaledFrameAtTime(0, MediaMetadataRetriever.OPTION_CLOSEST_SYNC, 800, 800)?.asImageBitmap()
                        } finally {
                            retriever.release()
                        }
                    }
                    else -> null
                }
            }.getOrNull()
        }
    }

    FormScreen(
        title = when {
            route.isPhoto -> "Send photo"
            isVideo -> "Send video"
            else -> "Send file"
        },
        onBack = { nav.close(route) },
        backLabel = "Cancel",
        actions = {
            TextButton(
                onClick = {
                    route.sent = true
                    state.sendFile(file.copy(caption = caption.trim()), route.key)
                    nav.close(route)
                },
                modifier = Modifier.testTag("sendAttachmentButton"),
            ) { Text("Send", fontWeight = FontWeight.SemiBold) }
        },
    ) {
        val picture = preview
        if (picture != null) {
            Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                Image(
                    picture,
                    contentDescription = if (isVideo) "The video you are sending" else "The photo you are sending",
                    contentScale = ContentScale.Fit,
                    modifier = Modifier.heightIn(max = 340.dp).clip(RoundedCornerShape(18.dp)),
                )
                if (isVideo) {
                    Box(
                        Modifier.size(60.dp).clip(CircleShape).background(Color.Black.copy(alpha = 0.45f)),
                        contentAlignment = Alignment.Center,
                    ) { Icon(Icons.Filled.PlayArrow, contentDescription = null, tint = Color.White, modifier = Modifier.size(32.dp)) }
                }
            }
        } else if (!route.isPhoto && !isVideo) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(18.dp))
                    .background(MaterialTheme.colorScheme.surfaceContainer)
                    .padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                Box(
                    Modifier.size(56.dp).clip(RoundedCornerShape(14.dp)).background(accent.copy(alpha = 0.12f)),
                    contentAlignment = Alignment.Center,
                ) { Icon(fileIcon(file.name, file.mime), contentDescription = null, tint = accent, modifier = Modifier.size(28.dp)) }
                Column {
                    Text(file.name, style = MaterialTheme.typography.titleMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    Text(
                        "${Format.size(file.file.length())} · to $contactName",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        } else {
            Box(Modifier.fillMaxWidth().height(200.dp), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
        }
        VoidTextField(
            value = caption,
            onValueChange = { caption = it },
            placeholder = "Add a caption (optional)",
            singleLine = false,
            maxLines = 4,
            modifier = Modifier.testTag("captionField"),
        )
        Disclosure(
            if (route.isPhoto || isVideo) Icons.Filled.LocationOff else Icons.Filled.Info,
            when {
                route.isPhoto -> "Void sends the picture only: where and when it was taken, and on what, are removed first."
                // Not re-encoded on Android, unlike iOS: it goes at the size it was recorded.
                isVideo -> "Void sends the video only: where it was recorded, and on what, are removed first. " +
                    "It goes at the size it was recorded, so a long one takes a while over Tor."
                else -> "Void sends this file exactly as it is. Anything the file keeps inside itself — an author's " +
                    "name, edits, location — goes with it."
            },
        )
        Disclosure(
            Icons.Filled.Lock,
            "Files travel to the relay encrypted, over a connection of their own. Someone watching your " +
                "connection can see that you sent something about this size.",
        )
    }
}

@Composable
private fun Disclosure(icon: ImageVector, text: String) {
    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(18.dp))
        Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

