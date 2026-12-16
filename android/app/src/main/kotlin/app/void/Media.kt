package app.void

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.media.AudioAttributes
import android.media.ExifInterface
import android.media.MediaCodec
import android.media.MediaDataSource
import android.media.MediaExtractor
import android.media.MediaFormat
import android.media.MediaMetadataRetriever
import android.media.MediaMuxer
import android.media.MediaPlayer
import android.media.MediaRecorder
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import android.util.LruCache
import android.webkit.MimeTypeMap
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter
import java.util.UUID
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sqrt
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Files Void writes in the clear — a photo being prepared, a file opened to
 * view or share — in the app's own cache, each in a folder of its own. They are
 * removed when done with, when the user comes back to Void, and at launch.
 */
object TempFiles {
    fun root(context: Context): File = File(context.cacheDir, "void-temp")

    /** A fresh path for a file called [name]. */
    fun path(context: Context, name: String): File {
        val dir = File(root(context), UUID.randomUUID().toString()).apply { mkdirs() }
        return File(dir, safeName(name))
    }

    fun remove(file: File) {
        file.delete()
        file.parentFile?.let { parent -> if (parent.list().isNullOrEmpty()) parent.delete() }
    }

    fun removeAll(context: Context) {
        root(context).deleteRecursively()
    }

    /** A name with nothing in it that could reach outside its folder. */
    fun safeName(name: String): String {
        val cleaned = name.replace('/', '_').replace('\\', '_').replace("\u0000", "").trim().trimStart('.')
        return cleaned.ifBlank { "file" }.take(120)
    }
}

/** A file the user chose to send, already copied somewhere private. */
data class OutgoingFile(
    val file: File,
    val name: String,
    val mime: String,
    val width: Int = 0,
    val height: Int = 0,
    val caption: String = "",
)

/** Reads a byte array as a media source, so sound and video play from memory, never from a file in the clear. */
class ByteMediaSource(private val bytes: ByteArray) : MediaDataSource() {
    override fun readAt(position: Long, buffer: ByteArray, offset: Int, size: Int): Int {
        if (position >= bytes.size) return -1
        val count = min(size.toLong(), bytes.size - position).toInt()
        System.arraycopy(bytes, position.toInt(), buffer, offset, count)
        return count
    }

    override fun getSize(): Long = bytes.size.toLong()

    override fun close() {}
}

/** Decoding pictures, upright and no bigger than needed. */
object Images {
    /** Decode [bytes] into a bitmap whose longer side is at most [maxPixels], turned the way its camera meant. */
    fun decode(bytes: ByteArray, maxPixels: Int): Bitmap? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
        var sample = 1
        while (max(bounds.outWidth, bounds.outHeight) / (sample * 2) >= maxPixels) sample *= 2
        val raw = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, BitmapFactory.Options().apply { inSampleSize = sample })
            ?: return null
        val orientation = runCatching {
            ExifInterface(ByteArrayInputStream(bytes)).getAttributeInt(
                ExifInterface.TAG_ORIENTATION,
                ExifInterface.ORIENTATION_NORMAL,
            )
        }.getOrDefault(ExifInterface.ORIENTATION_NORMAL)
        val upright = orient(raw, orientation)
        val longer = max(upright.width, upright.height)
        if (longer <= maxPixels) return upright
        val scale = maxPixels.toFloat() / longer
        val scaled = Bitmap.createScaledBitmap(
            upright,
            max(1, (upright.width * scale).toInt()),
            max(1, (upright.height * scale).toInt()),
            true,
        )
        if (scaled !== upright) upright.recycle()
        return scaled
    }

    private fun orient(bitmap: Bitmap, orientation: Int): Bitmap {
        val matrix = Matrix()
        when (orientation) {
            ExifInterface.ORIENTATION_ROTATE_90 -> matrix.postRotate(90f)
            ExifInterface.ORIENTATION_ROTATE_180 -> matrix.postRotate(180f)
            ExifInterface.ORIENTATION_ROTATE_270 -> matrix.postRotate(270f)
            ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> matrix.postScale(-1f, 1f)
            ExifInterface.ORIENTATION_FLIP_VERTICAL -> matrix.postScale(1f, -1f)
            ExifInterface.ORIENTATION_TRANSPOSE -> {
                matrix.postRotate(90f)
                matrix.postScale(-1f, 1f)
            }
            ExifInterface.ORIENTATION_TRANSVERSE -> {
                matrix.postRotate(270f)
                matrix.postScale(-1f, 1f)
            }
            else -> return bitmap
        }
        val turned = Bitmap.createBitmap(bitmap, 0, 0, bitmap.width, bitmap.height, matrix, true)
        if (turned !== bitmap) bitmap.recycle()
        return turned
    }

    /** The width and height a picture file says it has, without decoding it. */
    fun size(file: File): Pair<Int, Int> {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeFile(file.path, bounds)
        return max(0, bounds.outWidth) to max(0, bounds.outHeight)
    }
}

/**
 * Getting what the user picked ready to send — the mirror of iOS's
 * `OutgoingMedia`. A photo is re-encoded from its pixels alone, so none of its
 * metadata — location, time, camera — leaves the phone; a video is copied
 * track by track into a new file, which leaves its metadata behind; any other
 * file goes exactly as it is.
 */
object OutgoingMedia {
    /** The longest side a sent photo keeps. Enough for any phone screen, and a few hundred kilobytes over Tor. */
    const val MAX_PIXELS = 2048

    private fun stamp(): String = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd 'at' HH.mm.ss"))

    /** Thrown when a file is bigger than Void sends, before copying it. */
    private fun checkSize(size: Long) {
        if (size > VoidCore.attachmentMaxBytes()) throw VoidException(VoidStatus.TOO_LARGE)
    }

    fun preparePhoto(context: Context, uri: Uri): OutgoingFile? {
        val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: return null
        return preparePhoto(context, bytes)
    }

    fun preparePhoto(context: Context, bytes: ByteArray): OutgoingFile? {
        val bitmap = Images.decode(bytes, MAX_PIXELS) ?: return null
        val file = TempFiles.path(context, "photo.jpg")
        val written = FileOutputStream(file).use { bitmap.compress(Bitmap.CompressFormat.JPEG, 82, it) }
        val size = bitmap.width to bitmap.height
        bitmap.recycle()
        if (!written) {
            TempFiles.remove(file)
            return null
        }
        return OutgoingFile(file, "Photo ${stamp()}.jpg", "image/jpeg", size.first, size.second)
    }

    /** A profile picture: the middle square, 512 pixels a side — about forty kilobytes, so a few seconds over Tor. */
    fun prepareProfilePicture(context: Context, bytes: ByteArray): OutgoingFile? {
        val bitmap = Images.decode(bytes, 1536) ?: return null
        val side = min(bitmap.width, bitmap.height)
        val square = Bitmap.createBitmap(bitmap, (bitmap.width - side) / 2, (bitmap.height - side) / 2, side, side)
        val scaled = Bitmap.createScaledBitmap(square, 512, 512, true)
        val file = TempFiles.path(context, "profile.jpg")
        val written = FileOutputStream(file).use { scaled.compress(Bitmap.CompressFormat.JPEG, 80, it) }
        if (scaled !== square) scaled.recycle()
        if (square !== bitmap) square.recycle()
        bitmap.recycle()
        if (!written) {
            TempFiles.remove(file)
            return null
        }
        return OutgoingFile(file, "profile.jpg", "image/jpeg", 512, 512)
    }

    /**
     * A video, copied sample by sample into a new MP4 — the tracks only, so
     * where and when it was recorded, and on what, stay behind. It is not made
     * smaller: a long video can be too big to send.
     */
    fun prepareVideo(context: Context, uri: Uri): OutgoingFile? {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst() && !cursor.isNull(0)) checkSize(cursor.getLong(0))
        }
        val out = TempFiles.path(context, "video.mp4")
        val extractor = MediaExtractor()
        var muxer: MediaMuxer? = null
        var width = 0
        var height = 0
        var rotation = 0
        try {
            val descriptor = context.contentResolver.openFileDescriptor(uri, "r") ?: return null
            descriptor.use { extractor.setDataSource(it.fileDescriptor) }
            val writer = MediaMuxer(out.path, MediaMuxer.OutputFormat.MUXER_OUTPUT_MPEG_4)
            muxer = writer
            val tracks = mutableMapOf<Int, Int>()
            for (index in 0 until extractor.trackCount) {
                val format = extractor.getTrackFormat(index)
                val mime = format.getString(MediaFormat.KEY_MIME) ?: continue
                if (!mime.startsWith("video/") && !mime.startsWith("audio/")) continue
                if (mime.startsWith("video/")) {
                    width = format.getInteger(MediaFormat.KEY_WIDTH)
                    height = format.getInteger(MediaFormat.KEY_HEIGHT)
                    if (format.containsKey(MediaFormat.KEY_ROTATION)) rotation = format.getInteger(MediaFormat.KEY_ROTATION)
                }
                extractor.selectTrack(index)
                tracks[index] = writer.addTrack(format)
            }
            if (tracks.isEmpty()) {
                out.delete()
                return null
            }
            writer.setOrientationHint(rotation)
            writer.start()
            val buffer = ByteBuffer.allocate(8 * 1024 * 1024)
            val info = MediaCodec.BufferInfo()
            while (true) {
                val track = extractor.sampleTrackIndex
                if (track < 0) break
                val size = extractor.readSampleData(buffer, 0)
                if (size < 0) break
                info.set(
                    0,
                    size,
                    extractor.sampleTime,
                    if (extractor.sampleFlags and MediaExtractor.SAMPLE_FLAG_SYNC != 0) MediaCodec.BUFFER_FLAG_KEY_FRAME else 0,
                )
                tracks[track]?.let { writer.writeSampleData(it, buffer, info) }
                extractor.advance()
            }
            writer.stop()
        } catch (e: VoidException) {
            TempFiles.remove(out)
            throw e
        } catch (e: Exception) {
            TempFiles.remove(out)
            return null
        } finally {
            runCatching { muxer?.release() }
            extractor.release()
        }
        if (out.length() > VoidCore.attachmentMaxBytes()) {
            TempFiles.remove(out)
            throw VoidException(VoidStatus.TOO_LARGE)
        }
        val (w, h) = if (rotation % 180 == 90) height to width else width to height
        return OutgoingFile(out, "Video ${stamp()}.mp4", "video/mp4", w, h)
    }

    /** A copy of a file the user picked, made while access to it is granted. */
    fun prepareFile(context: Context, uri: Uri): OutgoingFile? {
        val resolver = context.contentResolver
        var name = "File"
        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                cursor.getString(0)?.let { name = it }
                if (!cursor.isNull(1)) checkSize(cursor.getLong(1))
            }
        }
        val extension = name.substringAfterLast('.', "").lowercase()
        val mime = resolver.getType(uri)
            ?: MimeTypeMap.getSingleton().getMimeTypeFromExtension(extension)
            ?: "application/octet-stream"
        val copy = TempFiles.path(context, name)
        val copied = resolver.openInputStream(uri)?.use { input -> copy.outputStream().use { input.copyTo(it) } }
        if (copied == null) {
            TempFiles.remove(copy)
            return null
        }
        checkSizeAfterCopy(copy)
        val (width, height) = if (mime.startsWith("image/")) Images.size(copy) else 0 to 0
        return OutgoingFile(copy, TempFiles.safeName(name), mime, width, height)
    }

    private fun checkSizeAfterCopy(file: File) {
        if (file.length() > VoidCore.attachmentMaxBytes()) {
            TempFiles.remove(file)
            throw VoidException(VoidStatus.TOO_LARGE)
        }
    }
}

/**
 * Profile pictures this phone holds, by their owner's fingerprint (D-042):
 * what every avatar draws, once one has arrived.
 */
object ProfilePictures {
    val images = mutableStateMapOf<String, ImageBitmap>()
    private val ids = mutableMapOf<String, String>()

    fun id(owner: String): String? = ids[owner]

    fun set(owner: String, image: ImageBitmap?, id: String?) {
        if (image == null) {
            images.remove(owner)
            ids.remove(owner)
        } else {
            images[owner] = image
            ids[owner] = id.orEmpty()
        }
    }

    fun keepOnly(owners: Set<String>) {
        for (owner in images.keys.toList()) {
            if (owner !in owners) {
                images.remove(owner)
                ids.remove(owner)
            }
        }
    }

    fun clear() {
        images.clear()
        ids.clear()
    }
}

/** Pictures decoded for the conversation, kept while there is room. */
object Thumbnails {
    private val cache = object : LruCache<String, ImageBitmap>(48 * 1024 * 1024) {
        override fun sizeOf(key: String, value: ImageBitmap): Int = value.width * value.height * 4
    }

    fun cached(key: String): ImageBitmap? = cache.get(key)

    /** A received or sent photo, decoded from the sealed copy's bytes in memory. */
    suspend fun image(state: AppState, file: AttachmentInfo, maxPixels: Int = 1280): ImageBitmap? {
        val key = "${file.key}:$maxPixels"
        cache.get(key)?.let { return it }
        val bytes = state.attachmentData(file) ?: return null
        val image = withContext(Dispatchers.Default) { Images.decode(bytes, maxPixels)?.asImageBitmap() } ?: return null
        cache.put(key, image)
        return image
    }

    /** The first moment of a video, from the sealed copy's bytes in memory. */
    suspend fun video(state: AppState, file: AttachmentInfo): ImageBitmap? {
        val key = "${file.key}:video"
        cache.get(key)?.let { return it }
        val bytes = state.attachmentData(file) ?: return null
        val image = withContext(Dispatchers.Default) {
            val retriever = MediaMetadataRetriever()
            try {
                retriever.setDataSource(ByteMediaSource(bytes))
                val frame = retriever.getScaledFrameAtTime(100_000, MediaMetadataRetriever.OPTION_CLOSEST_SYNC, 640, 640)
                    ?: retriever.frameAtTime
                frame?.asImageBitmap()
            } catch (e: Exception) {
                null
            } finally {
                runCatching { retriever.release() }
            }
        } ?: return null
        cache.put(key, image)
        return image
    }

    fun clear() = cache.evictAll()
}

/**
 * Voice messages playing: one at a time, from the sealed copy's bytes in
 * memory. How long each is, once read.
 */
object VoicePlayback {
    var playing by mutableStateOf<String?>(null)
        private set
    var progress by mutableStateOf(0f)
        private set
    val durations = mutableStateMapOf<String, Double>()

    private var player: MediaPlayer? = null
    private var ticker: Job? = null

    /** Read how long a voice message is. */
    fun noteDuration(key: String, bytes: ByteArray) {
        if (durations.containsKey(key)) return
        val retriever = MediaMetadataRetriever()
        try {
            retriever.setDataSource(ByteMediaSource(bytes))
            retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)?.toLongOrNull()?.let {
                durations[key] = it / 1000.0
            }
        } catch (e: Exception) {
            // Unreadable: the bubble says "Voice message" instead of a length.
        } finally {
            runCatching { retriever.release() }
        }
    }

    /** Play [key], or pause it if it is the one playing. */
    fun toggle(key: String, bytes: ByteArray, scope: CoroutineScope) {
        if (playing == key) {
            stop()
            return
        }
        stop()
        val media = MediaPlayer()
        try {
            media.setAudioAttributes(
                AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_MEDIA)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                    .build(),
            )
            media.setDataSource(ByteMediaSource(bytes))
            media.prepare()
        } catch (e: Exception) {
            media.release()
            return
        }
        media.setOnCompletionListener { stop() }
        media.start()
        player = media
        playing = key
        progress = 0f
        ticker = scope.launch {
            while (isActive) {
                val current = player ?: break
                val total = current.duration
                if (total > 0) progress = (current.currentPosition.toFloat() / total).coerceIn(0f, 1f)
                delay(100)
            }
        }
    }

    fun stop() {
        ticker?.cancel()
        ticker = null
        player?.let {
            runCatching { it.stop() }
            it.release()
        }
        player = null
        playing = null
        progress = 0f
    }
}

/**
 * Records a voice message: AAC in an MP4 container, mono, 24 kHz at 32 kbit/s
 * — what iOS records — up to five minutes. The microphone permission must
 * already be granted.
 */
class VoiceRecorder(private val context: Context) {
    var isRecording by mutableStateOf(false)
        private set
    var elapsed by mutableStateOf(0.0)
        private set

    /** From 0 to 1, how loud it is right now. */
    var level by mutableStateOf(0f)
        private set

    private var recorder: MediaRecorder? = null
    private var file: File? = null
    private var ticker: Job? = null
    private var startedAt = 0L
    private var stoppedAt = 0L

    fun start(scope: CoroutineScope): Boolean {
        cancel()
        val output = TempFiles.path(context, "voice.m4a")
        val media = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) MediaRecorder(context) else {
            @Suppress("DEPRECATION")
            MediaRecorder()
        }
        try {
            media.setAudioSource(MediaRecorder.AudioSource.MIC)
            media.setOutputFormat(MediaRecorder.OutputFormat.MPEG_4)
            media.setAudioEncoder(MediaRecorder.AudioEncoder.AAC)
            media.setAudioSamplingRate(24_000)
            media.setAudioChannels(1)
            media.setAudioEncodingBitRate(32_000)
            media.setMaxDuration(MAX_SECONDS * 1000)
            media.setOutputFile(output.path)
            media.setOnInfoListener { _, what, _ ->
                if (what == MediaRecorder.MEDIA_RECORDER_INFO_MAX_DURATION_REACHED) halt()
            }
            media.prepare()
            media.start()
        } catch (e: Exception) {
            media.release()
            TempFiles.remove(output)
            return false
        }
        recorder = media
        file = output
        startedAt = System.currentTimeMillis()
        stoppedAt = 0L
        elapsed = 0.0
        level = 0f
        isRecording = true
        ticker = scope.launch {
            while (isActive) {
                val end = if (stoppedAt != 0L) stoppedAt else System.currentTimeMillis()
                elapsed = (end - startedAt) / 1000.0
                level = if (stoppedAt != 0L) 0f else {
                    val amplitude = runCatching { recorder?.maxAmplitude ?: 0 }.getOrDefault(0)
                    sqrt((amplitude / 32_767f).coerceIn(0f, 1f))
                }
                delay(100)
            }
        }
        return true
    }

    /** Stop the microphone but keep what was recorded: the five-minute limit. */
    private fun halt() {
        if (stoppedAt != 0L) return
        stoppedAt = System.currentTimeMillis()
        recorder?.let {
            runCatching { it.stop() }
            it.release()
        }
        recorder = null
    }

    /** Stop and hand over the recording, or null if there is nothing worth sending. */
    fun finish(): File? {
        val output = file
        val media = recorder
        var ok = true
        if (media != null) {
            ok = runCatching { media.stop() }.isSuccess
            media.release()
        }
        recorder = null
        val length = (if (stoppedAt != 0L) stoppedAt else System.currentTimeMillis()) - startedAt
        reset()
        file = null
        if (output == null) return null
        if (!ok || length < 500 || output.length() == 0L) {
            TempFiles.remove(output)
            return null
        }
        return output
    }

    fun cancel() {
        recorder?.let {
            runCatching { it.stop() }
            it.release()
        }
        recorder = null
        file?.let { TempFiles.remove(it) }
        file = null
        reset()
    }

    private fun reset() {
        ticker?.cancel()
        ticker = null
        isRecording = false
        elapsed = 0.0
        level = 0f
        stoppedAt = 0L
    }

    companion object {
        const val MAX_SECONDS = 300
    }
}
