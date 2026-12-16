package app.void

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.AudioDeviceInfo
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaFormat
import android.media.MediaRecorder
import android.media.audiofx.AcousticEchoCanceler
import android.os.Build
import androidx.core.content.ContextCompat
import java.nio.ByteBuffer
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/**
 * Captures, encodes, sends, receives, decodes and plays one call's audio.
 *
 * ## Why the codec is here and not in Rust
 *
 * `void-crypto` has exactly two third-party dependencies and `check_deps.sh`
 * fails the build on a third (NFR-SEC-07). Linking libopus would mean C in the
 * workspace, `unsafe` outside the two FFI crates, and an exemption in that
 * check — for a codec Android has shipped in `MediaCodec` since API 21. So the
 * core stays codec-agnostic and moves opaque bytes, and this file is the only
 * place on Android that knows what those bytes are.
 *
 * ## Constant bitrate, deliberately
 *
 * The encoder runs at a fixed bitrate with no voice-activity detection. A
 * variable-rate codec makes packet sizes track the shape of speech, which
 * leaks phonetics to anyone counting bytes — a published attack, not a
 * hypothetical one. The core pads every frame to one size regardless;
 * configuring the encoder to match means that padding is not also wasting
 * bandwidth on a circuit that has none to spare.
 *
 * ## Three threads
 *
 * - Capture reads the microphone one 20 ms frame at a time, encodes it, and
 *   queues the packet — at most 200 ms of them; older ones are dropped.
 * - A paced sender sends exactly one frame every 20 ms: the next packet, or
 *   silence if there is none or the microphone is muted. The cadence never
 *   varies, so the traffic shape does not reveal who is talking, when, or
 *   whether they are muted.
 * - A receiver blocks on the network, decodes, and plays — and decides when the
 *   call has dropped: the connection closed, or ten seconds passed with nothing
 *   authenticated arriving.
 *
 * Teardown is [stop]: close the media so a blocked receive wakes, join all
 * three threads, release the codecs and audio devices, then free the media.
 *
 * ## Group calls (D-053)
 *
 * A call has one leg — one media connection — per person on the other end.
 * Someone on a group call who is not hosting it has one, to the host. The
 * host has one per person and is the hub: every 20 ms it sends each a mix of
 * its microphone and everyone else's latest frame, encoded for that leg
 * alone, so each hears everyone but themselves. Each leg keeps the constant
 * cadence, so on each circuit a group call looks like a one-to-one call.
 */
class CallAudio(
    context: Context,
    media: CallMedia,
) {
    /** 20 ms frames at 16 kHz mono — wideband speech, which is as much as a
     *  circuit this slow carries without the delay growing further. */
    private val sampleRate = 16_000
    private val bitRate = 16_000
    private val frameMs = VoidCore.callFrameMs().toInt()
    private val samplesPerFrame = sampleRate * frameMs / 1000
    private val frameBytes = samplesPerFrame * 2
    private val maxPayload = VoidCore.callPayloadLen()

    private val appContext = context.applicationContext
    private val audioManager = context.getSystemService(AudioManager::class.java)
    private var previousAudioMode = AudioManager.MODE_NORMAL

    /** Whether the microphone is muted. Muting sends silence on the same cadence. */
    @Volatile var muted: Boolean = false

    /**
     * Whether the call plays through the loudspeaker rather than the earpiece
     * (or a headset, if one is connected). A video call starts on it — the
     * phone is held at arm's length — and a voice call at the ear.
     */
    var isSpeaker: Boolean = false
        set(value) {
            field = value
            if (running) route(value)
        }

    /**
     * Called on a leg's receiving thread after every receive, whatever it
     * produced, with that leg's media — where a video call takes the frames
     * that arrived with it, on the thread that already holds them. Set before
     * [start].
     */
    var afterReceive: ((CallMedia) -> Unit)? = null

    /** What the call has carried so far, for the call screen's details. */
    class Stats {
        @Volatile var sentAudio = 0
        @Volatile var sentSilence = 0
        @Volatile var receivedAudio = 0
        @Volatile var receivedSilence = 0
    }

    val stats = Stats()

    /** Called once, from the receiving thread, on the first leg's first authenticated frame. Set before [start]. */
    var onConnected: (() -> Unit)?
        get() = first.onConnected
        set(value) {
            first.onConnected = value
        }

    /**
     * Called once, from an audio thread, when the first leg is over from this
     * end's point of view: `true` if the connection closed — nearly always the
     * other end hanging up, whose relayed "ended" arrives seconds later —
     * `false` if it stalled, open but carrying nothing authenticated for ten
     * seconds, or the audio failed. Set before [start].
     */
    var onDropped: ((connectionClosed: Boolean) -> Unit)?
        get() = first.onDropped
        set(value) {
            first.onDropped = value
        }

    /** One media connection, to one person (D-053). */
    private inner class Leg(val id: Int, val media: CallMedia) {
        var decoder: MediaCodec? = null
        var track: AudioTrack? = null
        var playbackRate = 16_000
        var playbackChannels = 1
        /** Only while hosting: this leg's own encoder, for its own mix. */
        @Volatile var encoder: MediaCodec? = null
        val out = ArrayBlockingQueue<ByteArray>(MAX_QUEUED_PACKETS)
        /** Decoded frames at 16 kHz, waiting to be mixed into what the others hear. */
        val mix = ArrayBlockingQueue<ShortArray>(MAX_MIX_FRAMES)
        @Volatile var open = true
        @Volatile var level = 0f
        val connected = AtomicBoolean(false)
        var onConnected: (() -> Unit)? = null
        var onDropped: ((Boolean) -> Unit)? = null
        var thread: Thread? = null
    }

    private val first = Leg(0, media)
    private val legs = java.util.concurrent.CopyOnWriteArrayList(listOf(first))
    private var nextLegId = 1

    /** Raw microphone frames, for the host's mixes. */
    private val micFrames = ArrayBlockingQueue<ShortArray>(MAX_QUEUED_PACKETS)

    @Volatile private var running = false
    private val stopped = AtomicBoolean(false)
    private val encoded = ArrayBlockingQueue<ByteArray>(MAX_QUEUED_PACKETS)

    private var record: AudioRecord? = null
    private var echoCanceler: AcousticEchoCanceler? = null
    private var encoder: MediaCodec? = null
    private val threads = mutableListOf<Thread>()

    /** Hosting a group call: more than one leg, each sent its own mix. */
    private val hosting get() = legs.size > 1

    /**
     * Start capture, playback, and the network threads. `RECORD_AUDIO` must
     * already be granted — asking mid-call is the wrong moment.
     */
    fun start(speaker: Boolean = false) {
        if (ContextCompat.checkSelfPermission(appContext, Manifest.permission.RECORD_AUDIO) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            throw SecurityException("the microphone permission has not been granted")
        }
        previousAudioMode = audioManager.mode
        audioManager.mode = AudioManager.MODE_IN_COMMUNICATION
        isSpeaker = speaker
        route(speaker)

        val minRecord = AudioRecord.getMinBufferSize(sampleRate, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT)
        val recorder = AudioRecord(
            MediaRecorder.AudioSource.VOICE_COMMUNICATION,
            sampleRate,
            AudioFormat.CHANNEL_IN_MONO,
            AudioFormat.ENCODING_PCM_16BIT,
            maxOf(minRecord, frameBytes * 4),
        )
        record = recorder
        if (recorder.state != AudioRecord.STATE_INITIALIZED) throw IllegalStateException("microphone unavailable")
        // Without echo cancellation the other person hears themselves a second
        // later, which on a line with this much delay is unusable.
        if (AcousticEchoCanceler.isAvailable()) {
            echoCanceler = AcousticEchoCanceler.create(recorder.audioSessionId)?.apply { enabled = true }
        }

        encoder = newEncoder()
        openLeg(first)

        running = true
        recorder.startRecording()

        threads += thread(name = "void-call-capture", priority = Thread.MAX_PRIORITY) { guarded(first) { captureLoop() } }
        threads += thread(name = "void-call-send", priority = Thread.MAX_PRIORITY) { guarded(first) { sendLoop() } }
        startReceiving(first)
    }

    private fun newEncoder(): MediaCodec =
        MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS).apply {
            configure(encoderFormat(), null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            start()
        }

    private fun openLeg(leg: Leg) {
        leg.track = buildTrack(sampleRate, 1).also { it.play() }
        leg.decoder = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS).apply {
            configure(decoderFormat(), null, null, 0)
            start()
        }
    }

    private fun startReceiving(leg: Leg) {
        leg.thread = thread(name = "void-call-receive-${leg.id}", priority = Thread.MAX_PRIORITY) {
            guarded(leg) { receiveLoop(leg) }
        }
    }

    // --- group calls (D-053) ------------------------------------------------------

    /**
     * Host: add a leg for someone just added to the call, its media already
     * connected. Returns its id, for [removeLeg].
     */
    @Synchronized
    fun addLeg(media: CallMedia, onConnected: () -> Unit, onDropped: (Boolean) -> Unit): Int {
        val leg = Leg(nextLegId++, media)
        leg.onConnected = onConnected
        leg.onDropped = onDropped
        openLeg(leg)
        // Every leg gets its own mix from now on, the first included.
        if (first.encoder == null) first.encoder = newEncoder()
        leg.encoder = newEncoder()
        legs += leg
        if (running) startReceiving(leg)
        return leg.id
    }

    /** Host: take a leg off the call — they hung up or dropped. Frees its media. */
    fun removeLeg(id: Int) {
        val leg = legs.firstOrNull { it.id == id } ?: return
        leg.open = false
        leg.media.close()
        legs.remove(leg)
        thread(name = "void-call-leg-teardown") {
            leg.thread?.join(3_000)
            release(leg)
            leg.media.free()
        }
    }

    /** The leg whose person is loudest now, if anyone is speaking: whose picture a group video call shows. */
    val loudestLeg: CallMedia?
        get() = legs.filter { it.open && it.level > 0.02f }.maxByOrNull { it.level }?.media

    private fun release(leg: Leg) {
        runCatching { leg.track?.stop() }
        runCatching { leg.track?.release() }
        runCatching { leg.decoder?.stop() }
        runCatching { leg.decoder?.release() }
        if (leg !== first) {
            runCatching { leg.encoder?.stop() }
            runCatching { leg.encoder?.release() }
        }
    }

    /**
     * Hang up the audio. Returns at once; the teardown — join the threads,
     * release the codecs and devices, free the media — finishes on its own
     * thread, in that order. Safe to call more than once.
     */
    fun stop() {
        if (!stopped.compareAndSet(false, true)) return
        running = false
        val all = legs.toList()
        all.forEach { it.media.close() }
        val joining = threads.toList() + all.mapNotNull { it.thread }
        thread(name = "void-call-teardown") {
            // A blocked receive wakes within about a tenth of a second of the
            // close, capture within one frame, the sender within one frame.
            joining.forEach { it.join(3_000) }
            runCatching { record?.stop() }
            runCatching { echoCanceler?.release() }
            runCatching { record?.release() }
            runCatching { encoder?.stop() }
            runCatching { encoder?.release() }
            runCatching { first.encoder?.stop() }
            runCatching { first.encoder?.release() }
            all.forEach { release(it) }
            runCatching { route(false) }
            runCatching { audioManager.mode = previousAudioMode }
            all.forEach { it.media.free() }
        }
    }

    /**
     * Send the call's audio to the loudspeaker, or back to the earpiece — or a
     * headset, which communication mode prefers whenever one is connected.
     */
    private fun route(speaker: Boolean) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            if (speaker) {
                audioManager.availableCommunicationDevices
                    .firstOrNull { it.type == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER }
                    ?.let { audioManager.setCommunicationDevice(it) }
            } else {
                audioManager.clearCommunicationDevice()
            }
        } else {
            @Suppress("DEPRECATION")
            audioManager.isSpeakerphoneOn = speaker
        }
    }

    /** An exception on an audio thread ends that leg rather than the process. */
    private inline fun guarded(leg: Leg, block: () -> Unit) {
        try {
            block()
        } catch (e: Exception) {
            dropped(leg, connectionClosed = false)
        }
    }

    /**
     * A playback track for PCM at `rate` Hz and `channels` channels, holding at
     * most [MAX_QUEUED_PLAYBACK_FRAMES] of it: the playback cap. Tor delivers
     * late packets in clumps (runs of half a second and more are in the
     * measurements); playing a clump in full would add its length to every
     * word that followed.
     */
    private fun buildTrack(rate: Int, channels: Int): AudioTrack {
        val mask = if (channels == 2) AudioFormat.CHANNEL_OUT_STEREO else AudioFormat.CHANNEL_OUT_MONO
        val minTrack = AudioTrack.getMinBufferSize(rate, mask, AudioFormat.ENCODING_PCM_16BIT)
        val bytesPerFrame = rate * frameMs / 1000 * 2 * channels
        return AudioTrack.Builder()
            .setAudioAttributes(
                AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                    .build(),
            )
            .setAudioFormat(
                AudioFormat.Builder()
                    .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                    .setSampleRate(rate)
                    .setChannelMask(mask)
                    .build(),
            )
            .setBufferSizeInBytes(maxOf(minTrack, bytesPerFrame * MAX_QUEUED_PLAYBACK_FRAMES))
            .setTransferMode(AudioTrack.MODE_STREAM)
            .build()
    }

    /**
     * Follow the decoder to whatever it actually produces. Android's Opus
     * decoder always outputs 48 kHz, whatever rate it was configured with;
     * played into a 16 kHz track that was three times too slow, and overran the
     * playback cap constantly. Only ever called on the leg's receiving thread,
     * which is the only user of its track until teardown.
     */
    private fun retune(leg: Leg, format: MediaFormat) {
        val rate = format.getInteger(MediaFormat.KEY_SAMPLE_RATE)
        val channels = if (format.containsKey(MediaFormat.KEY_CHANNEL_COUNT)) {
            format.getInteger(MediaFormat.KEY_CHANNEL_COUNT)
        } else {
            1
        }
        if (rate == leg.playbackRate && channels == leg.playbackChannels) return
        val replacement = buildTrack(rate, channels)
        leg.track?.let { old ->
            runCatching { old.stop() }
            old.release()
        }
        replacement.play()
        leg.track = replacement
        leg.playbackRate = rate
        leg.playbackChannels = channels
    }

    private fun encoderFormat(): MediaFormat =
        MediaFormat.createAudioFormat(MediaFormat.MIMETYPE_AUDIO_OPUS, sampleRate, 1).apply {
            setInteger(MediaFormat.KEY_BIT_RATE, bitRate)
            // CBR, not VBR — see the class docs. This is a privacy setting
            // wearing an audio setting's clothes.
            setInteger(MediaFormat.KEY_BITRATE_MODE, MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_CBR)
            setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, frameBytes)
        }

    /**
     * The decoder needs Opus's identification header and its two delays —
     * `csd-0`, `csd-1`, `csd-2` in MediaCodec's terms — and never got them,
     * so it could not decode anything. Both ends run the same encoder settings,
     * so the header is built here rather than sent.
     */
    private fun decoderFormat(): MediaFormat =
        MediaFormat.createAudioFormat(MediaFormat.MIMETYPE_AUDIO_OPUS, sampleRate, 1).apply {
            setByteBuffer("csd-0", ByteBuffer.wrap(opusHead()))
            setByteBuffer("csd-1", ByteBuffer.wrap(littleEndian(PRE_SKIP_NS)))
            setByteBuffer("csd-2", ByteBuffer.wrap(littleEndian(SEEK_PRE_ROLL_NS)))
        }

    /** RFC 7845's identification header for one channel at 16 kHz. */
    private fun opusHead(): ByteArray {
        val head = ByteArray(19)
        "OpusHead".toByteArray(Charsets.US_ASCII).copyInto(head)
        head[8] = 1 // version
        head[9] = 1 // channels
        head[10] = (PRE_SKIP_SAMPLES and 0xff).toByte()
        head[11] = (PRE_SKIP_SAMPLES shr 8).toByte()
        head[12] = (sampleRate and 0xff).toByte()
        head[13] = (sampleRate shr 8 and 0xff).toByte()
        head[14] = (sampleRate shr 16 and 0xff).toByte()
        head[15] = (sampleRate shr 24 and 0xff).toByte()
        // Output gain 0 and mapping family 0 (mono or stereo) are the zeros left.
        return head
    }

    private fun littleEndian(value: Long): ByteArray = ByteArray(8) { i -> (value shr (8 * i)).toByte() }

    // --- capture ---------------------------------------------------------------

    private fun captureLoop() {
        val recorder = record ?: return
        val codec = encoder ?: return
        val pcm = ByteArray(frameBytes)
        val info = MediaCodec.BufferInfo()
        while (running) {
            // Blocks for one frame's worth of audio, which is what paces this
            // loop at real time.
            var read = 0
            while (read < frameBytes && running) {
                val n = recorder.read(pcm, read, frameBytes - read)
                if (n <= 0) break
                read += n
            }
            if (!running || read < frameBytes) continue
            if (muted) {
                // Dropped, not kept: unmuting must not send what was said while muted.
                encoded.clear()
                micFrames.clear()
                continue
            }
            if (hosting) {
                val samples = ShortArray(samplesPerFrame) { i ->
                    ((pcm[2 * i].toInt() and 0xff) or (pcm[2 * i + 1].toInt() shl 8)).toShort()
                }
                while (!micFrames.offer(samples)) micFrames.poll()
            } else {
                feed(codec, pcm, frameBytes)
                drainEncoder(codec, info, encoded)
            }
        }
    }

    private fun feed(codec: MediaCodec, data: ByteArray, length: Int) {
        val index = codec.dequeueInputBuffer(CODEC_TIMEOUT_US)
        if (index < 0) return
        val buffer = codec.getInputBuffer(index) ?: return
        buffer.clear()
        buffer.put(data, 0, length)
        codec.queueInputBuffer(index, 0, length, System.nanoTime() / 1000, 0)
    }

    /**
     * Take every packet the encoder has ready, not just one — one per frame
     * fell behind whenever the codec produced two at once — and never send
     * its setup data as if it were audio.
     */
    private fun drainEncoder(codec: MediaCodec, info: MediaCodec.BufferInfo, into: ArrayBlockingQueue<ByteArray>) {
        while (true) {
            val index = codec.dequeueOutputBuffer(info, 0)
            if (index < 0) return
            val buffer = codec.getOutputBuffer(index)
            val isConfig = info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG != 0
            if (buffer != null && !isConfig && info.size > 0) {
                val packet = ByteArray(info.size)
                buffer.position(info.offset)
                buffer.get(packet)
                // Anything larger than the core carries is dropped rather than
                // cut: half an Opus packet is noise, not quieter speech.
                if (packet.size <= maxPayload) {
                    while (!into.offer(packet)) into.poll()
                }
            }
            codec.releaseOutputBuffer(index, false)
        }
    }

    // --- sending ---------------------------------------------------------------

    /** One frame every [frameMs] on every leg, on a clock that does not drift. */
    private fun sendLoop() {
        val frameNanos = frameMs * 1_000_000L
        var deadline = System.nanoTime()
        val silence = ByteArray(0)
        val info = MediaCodec.BufferInfo()
        while (running) {
            val open = legs.filter { it.open }
            if (open.isEmpty()) return
            if (open.size == 1 && !hosting) {
                val packet = if (muted) null else encoded.poll()
                if (packet == null) stats.sentSilence++ else stats.sentAudio++
                if (!open[0].media.send(packet ?: silence)) {
                    // Refused because the connection is gone: whichever of the
                    // two threads notices first, a closed connection means the same.
                    dropped(open[0], connectionClosed = true)
                }
            } else {
                // Host: each leg's next frame, taken once this tick, mixed into
                // everyone else's.
                val mic = if (muted) null else micFrames.poll()
                val latest = open.associateWith { it.mix.poll() }
                for ((index, leg) in open.withIndex()) {
                    var mixed: IntArray? = mic?.let { m -> IntArray(samplesPerFrame) { m[it].toInt() } }
                    for ((other, pcm) in latest) {
                        if (other === leg || pcm == null) continue
                        val sum = mixed ?: IntArray(samplesPerFrame)
                        for (i in 0 until samplesPerFrame) sum[i] += pcm[i].toInt()
                        mixed = sum
                    }
                    val codec = leg.encoder
                    if (mixed != null && codec != null) {
                        val bytes = ByteArray(frameBytes)
                        for (i in 0 until samplesPerFrame) {
                            val v = mixed[i].coerceIn(Short.MIN_VALUE.toInt(), Short.MAX_VALUE.toInt())
                            bytes[2 * i] = (v and 0xff).toByte()
                            bytes[2 * i + 1] = (v shr 8).toByte()
                        }
                        feed(codec, bytes, frameBytes)
                        drainEncoder(codec, info, leg.out)
                    }
                    val packet = if (mixed == null) null else leg.out.poll()
                    if (index == 0) {
                        if (packet == null) stats.sentSilence++ else stats.sentAudio++
                    }
                    if (!leg.media.send(packet ?: silence)) dropped(leg, connectionClosed = true)
                }
            }
            deadline += frameNanos
            val now = System.nanoTime()
            if (deadline > now) {
                val wait = deadline - now
                Thread.sleep(wait / 1_000_000, (wait % 1_000_000).toInt())
            } else if (now - deadline > 10 * frameNanos) {
                // Far behind: resynchronise instead of sending a burst.
                deadline = now
            }
        }
    }

    // --- receiving ---------------------------------------------------------------

    private fun receiveLoop(leg: Leg) {
        val codec = leg.decoder ?: return
        val info = MediaCodec.BufferInfo()
        var lastHeard = System.nanoTime()
        while (running && leg.open) {
            val received = leg.media.receive()
            afterReceive?.invoke(leg.media)
            when (received) {
                is MediaReceive.Audio -> {
                    lastHeard = System.nanoTime()
                    stats.receivedAudio++
                    announceConnected(leg)
                    feed(codec, received.frame, received.frame.size)
                    drainDecoder(leg, codec, info)
                }
                MediaReceive.Silence -> {
                    lastHeard = System.nanoTime()
                    stats.receivedSilence++
                    leg.level *= 0.8f
                    announceConnected(leg)
                }
                MediaReceive.Nothing -> {
                    if (System.nanoTime() - lastHeard > TimeUnit.SECONDS.toNanos(DROP_AFTER_SECONDS)) {
                        dropped(leg, connectionClosed = false)
                        return
                    }
                }
                MediaReceive.Closed -> {
                    if (running) dropped(leg, connectionClosed = true)
                    return
                }
            }
        }
    }

    private fun drainDecoder(leg: Leg, codec: MediaCodec, info: MediaCodec.BufferInfo) {
        while (true) {
            val index = codec.dequeueOutputBuffer(info, CODEC_TIMEOUT_US)
            if (index == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                retune(leg, codec.outputFormat)
                continue
            }
            if (index < 0) return
            val buffer = codec.getOutputBuffer(index)
            val out = leg.track
            if (buffer != null && out != null && info.size > 0) {
                val pcm = ByteArray(info.size)
                buffer.position(info.offset)
                buffer.get(pcm)
                play(out, pcm)
                keepForMix(leg, pcm)
            }
            codec.releaseOutputBuffer(index, false)
        }
    }

    /**
     * How loud this leg is, and — for the host of a group call — a copy at
     * 16 kHz mono for everyone else's mix. Android's decoder gives 48 kHz.
     */
    private fun keepForMix(leg: Leg, pcm: ByteArray) {
        val channels = leg.playbackChannels.coerceAtLeast(1)
        val frames = pcm.size / (2 * channels)
        if (frames == 0) return
        val step = leg.playbackRate.toDouble() / sampleRate
        val count = minOf(samplesPerFrame, (frames / step).toInt())
        val samples = ShortArray(samplesPerFrame)
        var energy = 0.0
        for (i in 0 until count) {
            val at = (i * step).toInt() * channels * 2
            val v = ((pcm[at].toInt() and 0xff) or (pcm[at + 1].toInt() shl 8)).toShort()
            samples[i] = v
            val f = v / 32768.0
            energy += f * f
        }
        val rms = kotlin.math.sqrt(energy / maxOf(count, 1)).toFloat()
        leg.level = leg.level * 0.8f + rms * 0.2f
        if (hosting) {
            while (!leg.mix.offer(samples)) leg.mix.poll()
        }
    }

    /**
     * Play without ever waiting. If the track's buffer — [MAX_QUEUED_PLAYBACK_FRAMES]
     * of audio — is full, the oldest audio is dropped rather than letting the
     * delay grow for the rest of the call.
     */
    private fun play(out: AudioTrack, pcm: ByteArray) {
        val written = out.write(pcm, 0, pcm.size, AudioTrack.WRITE_NON_BLOCKING)
        if (written in 0 until pcm.size) {
            out.pause()
            out.flush()
            out.play()
            out.write(pcm, 0, pcm.size, AudioTrack.WRITE_NON_BLOCKING)
        }
    }

    private fun announceConnected(leg: Leg) {
        if (leg.connected.compareAndSet(false, true)) leg.onConnected?.invoke()
    }

    /** A leg is over. The call goes on while any leg is open; the host decides from `onDropped`. */
    private fun dropped(leg: Leg, connectionClosed: Boolean) {
        val wasOpen = leg.open
        leg.open = false
        leg.media.close()
        if (legs.none { it.open }) running = false
        if (wasOpen && !stopped.get()) leg.onDropped?.invoke(connectionClosed)
    }

    private companion object {
        /** 200 ms of encoded audio waiting for the sender, at most. */
        const val MAX_QUEUED_PACKETS = 10

        /** A host mixes at most 100 ms behind any one person. */
        const val MAX_MIX_FRAMES = 5

        /** 400 ms of received audio waiting to be played, at most. */
        const val MAX_QUEUED_PLAYBACK_FRAMES = 20

        const val CODEC_TIMEOUT_US = 5_000L
        const val DROP_AFTER_SECONDS = 10L

        /** The encoder's lookahead, as Opus defines it: 312 samples at 48 kHz, 6.5 ms. */
        const val PRE_SKIP_SAMPLES = 312
        const val PRE_SKIP_NS = 6_500_000L

        /** RFC 7845's recommended seek pre-roll: 80 ms. */
        const val SEEK_PRE_ROLL_NS = 80_000_000L
    }
}
