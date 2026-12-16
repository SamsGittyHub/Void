package app.void

/**
 * The Kotlin side of the FFI boundary.
 *
 * FR-UI-01 requires native Kotlin with no cross-platform runtime in the trusted
 * path. This file is the entire seam between the Android UI and the Rust core.
 *
 * ## Why the security-critical text comes from Rust
 *
 * PRD §7.4.1, FR-UI-04, FR-REC-01 and FR-REC-03 specify wording the user must
 * see. Those strings live in the core and are fetched through JNI rather than
 * being retyped here — a copy in Swift and another in Kotlin is two chances for
 * someone to soften "this cannot be undone".
 *
 * ## Threads
 *
 * Engine calls can block — the engine holds its lock for a whole tick, and a
 * tick can wait on the network — so none of these may run on the main thread.
 * [AppState] runs every engine call on one dedicated thread.
 */
object VoidCore {

    init {
        // void_jni, not void_ffi: void-ffi exports a C ABI for iOS.
        // void-jni is the JNI-convention (Java_app_void_VoidCore_*) wrapper
        // around it that this file's `external fun`s actually resolve
        // against — see crates/void-jni/src/lib.rs and docs/DECISIONS.md's
        // D-023.
        System.loadLibrary("void_jni")
    }

    // --- lifecycle -----------------------------------------------------------

    /** An engine with a fresh identity, held in memory only — for tests. 0 on failure. */
    @JvmStatic external fun engineNew(): Long

    /**
     * Open this device's engine, restoring it or creating it on first launch
     * (D-026). Returns the handle, or 0; `outStatus[0]` receives the
     * [VoidStatus] ordinal, so [VoidStatus.LOCKED] — a key that does not open
     * the existing database — can be told apart. `nowMs` is in milliseconds.
     */
    @JvmStatic external fun engineOpen(
        dataDir: String,
        kek: ByteArray,
        backing: Int,
        nowMs: Long,
        outStatus: IntArray,
    ): Long

    /** Destroy an engine and zeroize its secrets. */
    @JvmStatic external fun engineFree(handle: Long)

    /** The stored history with one contact; parse with [StoredMessage.parseAll]. */
    @JvmStatic external fun messages(engineHandle: Long, fingerprint: ByteArray): ByteArray

    // --- identity ------------------------------------------------------------

    /** The local security code as pronounceable syllables (FR-ID-03). */
    @JvmStatic external fun fingerprintWords(handle: Long): String

    /** The local security code as decimal groups, for reading aloud. */
    @JvmStatic external fun fingerprintNumbers(handle: Long): String

    /** Render an arbitrary 32-byte fingerprint as proquint words. */
    @JvmStatic external fun fingerprintRenderWords(fingerprint: ByteArray): String

    /**
     * Compare a code the user typed or heard against a contact's (FR-DISC-04).
     *
     * Constant-time and formatting-tolerant on the Rust side. A comparison that
     * failed on whitespace would train users to ignore mismatches.
     */
    @JvmStatic external fun fingerprintMatches(expected: ByteArray, input: String): Boolean

    // --- required user-facing text -------------------------------------------

    /** PRD §7.4.1's required duress disclosure. */
    @JvmStatic external fun textDuressDisclosure(): String

    /** FR-UI-04's confirmation phrase. */
    @JvmStatic external fun textDuressConfirmation(): String

    /** FR-REC-01's device-loss warning. */
    @JvmStatic external fun textDeviceLossWarning(): String

    /** FR-REC-03's export storage warning. */
    @JvmStatic external fun textExportStorageWarning(): String

    /**
     * What the user must be told before a call connects.
     *
     * From the core, not retyped here — see `void_proto::call::CALL_DISCLOSURE`,
     * including why it does not claim location exposure.
     */
    @JvmStatic external fun textCallDisclosure(): String

    /** Plain-language description of what protects the keys (NFR-COMP-02). */
    @JvmStatic external fun vaultBackingDescription(backing: Int): String

    /** The protocol identifier, for the about screen. */
    @JvmStatic external fun protocolId(): String

    /** The fixed record size (FR-MSG-02). */
    @JvmStatic external fun recordSize(): Int

    // --- duress and the lock screen -------------------------------------------

    /** Opaque handle to a PIN verifier, or 0 on failure. `duressPin` may be empty. */
    @JvmStatic external fun pinVerifierNew(unlockPin: ByteArray, duressPin: ByteArray, salt: ByteArray): Long

    @JvmStatic external fun pinVerifierFree(handle: Long)

    /** Matches [PinOutcome]'s ordinals: 0 unlock, 1 duress, 2 wrong, 3 error. */
    @JvmStatic external fun pinCheck(handle: Long, pin: ByteArray): Int

    /** The RAM/store half of duress destruction (FR-STOR-02). */
    @JvmStatic external fun engineDuressDestroy(handle: Long): Boolean

    // --- Tor -------------------------------------------------------------------

    /** Blocks the calling thread until bootstrap succeeds or fails. Call off the UI thread. */
    @JvmStatic external fun torBootstrap(stateDir: String, cacheDir: String): Long

    @JvmStatic external fun torFree(handle: Long)

    /** Matches [VoidStatus]'s ordinals (see void-ffi). Blocks on the network. */
    @JvmStatic external fun engineAttachTor(engineHandle: Long, torHandle: Long, onionAddress: String, port: Int): Int

    // --- invitations (FR-DISC-01, FR-DISC-02) ------------------------------

    /**
     * Make an invitation. `null` on failure. `now` and `ttlSeconds` are in
     * **seconds** — a millisecond value is refused, not misread.
     */
    @JvmStatic external fun createInvite(
        engineHandle: Long,
        relayHint: ByteArray,
        myLabel: String,
        contactLabel: String,
        now: Long,
        ttlSeconds: Long,
    ): NativeInviteResult?

    @JvmStatic external fun cancelInvite(engineHandle: Long, inviteId: ByteArray): Boolean

    /** Parse with [ContactEvent.parseAll]. */
    @JvmStatic external fun takeContactEvents(engineHandle: Long): ByteArray

    @JvmStatic external fun openInvite(engineHandle: Long, link: String, now: Long): NativeOpenResult?

    @JvmStatic external fun confirmInvite(
        engineHandle: Long,
        fetchId: ByteArray,
        localName: String,
        firstMessage: String,
        now: Long,
    ): NativeStartResult?

    @JvmStatic external fun cancelFetch(engineHandle: Long, fetchId: ByteArray): Boolean

    /** Records still to park on the relay, or -1 once the invitation is no longer outstanding. */
    @JvmStatic external fun inviteStatus(engineHandle: Long, inviteId: ByteArray): Int

    @JvmStatic external fun inviteLink(engineHandle: Long, inviteId: ByteArray): String

    // --- settings and names ------------------------------------------------------

    /** Returns the [VoidStatus] ordinal. */
    @JvmStatic external fun renameContact(engineHandle: Long, fingerprint: ByteArray, name: String): Int

    @JvmStatic external fun inviteName(engineHandle: Long): String

    @JvmStatic external fun setInviteName(engineHandle: Long, name: String): Boolean

    @JvmStatic external fun protectionAcknowledged(engineHandle: Long): Boolean

    @JvmStatic external fun acknowledgeProtection(engineHandle: Long): Boolean

    // --- messages and contacts -------------------------------------------------

    @JvmStatic external fun send(engineHandle: Long, fingerprint: ByteArray, text: String, now: Long): NativeSendResult?

    @JvmStatic external fun tick(engineHandle: Long, nowMs: Long): NativeTickResult?

    /** Encoding: repeated `(fingerprint: 32 bytes, trust: u8, u16 LE name length, UTF-8 name)`. */
    @JvmStatic external fun contacts(engineHandle: Long): ByteArray

    @JvmStatic external fun markVerified(engineHandle: Long, fingerprint: ByteArray): Boolean

    @JvmStatic external fun acknowledgeKeyChange(engineHandle: Long, fingerprint: ByteArray): Boolean

    @JvmStatic external fun revokeContact(engineHandle: Long, fingerprint: ByteArray): Boolean

    // --- calls ---------------------------------------------------------------
    //
    // Two halves that have nothing to do with each other. Signalling — place,
    // answer, end, drain events — goes through the engine exactly as a message
    // does. Media is a direct onion connection and carries opaque encoded
    // audio; no media key ever becomes a Kotlin object beyond the byte array
    // that is handed straight back into `callMediaConnect`.
    //
    // See docs/DECISIONS.md D-024 and D-028, and
    // experiments/onion-call/RESULTS.md for the latency this costs.

    /** Publish an ephemeral onion service for an outgoing call. 0 on failure. */
    @JvmStatic external fun callHostPublish(torHandle: Long, keyDir: String): Long

    /** The address to put in the offer. */
    @JvmStatic external fun callHostAddress(hostHandle: Long): String

    /**
     * Blocks until the callee connects, the answer window closes, or
     * [callHostCancel]. Never call on the main thread. 0 on failure.
     */
    @JvmStatic external fun callHostAccept(hostHandle: Long, mediaSecret: ByteArray, callId: ByteArray, video: Boolean): Long

    /** Wake a blocked [callHostAccept]. */
    @JvmStatic external fun callHostCancel(hostHandle: Long)

    /** Unpublish the service and delete its keys once nothing is using it. */
    @JvmStatic external fun callHostFree(hostHandle: Long)

    /** Dial the caller's service (the callee side). Blocks. 0 on failure. */
    @JvmStatic external fun callMediaConnect(
        torHandle: Long,
        onionAddress: String,
        port: Int,
        mediaSecret: ByteArray,
        callId: ByteArray,
        video: Boolean,
    ): Long

    /** Encrypt and send one encoded audio frame. Empty means silence. False once the connection is gone. */
    @JvmStatic external fun callMediaSend(mediaHandle: Long, audio: ByteArray): Boolean

    /**
     * Receive one frame, waiting up to two seconds. The first byte is the
     * status — 0 audio, 1 authenticated silence, 2 nothing, 3 closed — and the
     * rest is the audio, present only for 0.
     */
    @JvmStatic external fun callMediaRecv(mediaHandle: Long): ByteArray

    /** Wake a blocked [callMediaRecv] and refuse later sends. */
    @JvmStatic external fun callMediaClose(mediaHandle: Long)

    @JvmStatic external fun callMediaFree(mediaHandle: Long)

    /** The virtual port every call's service listens on. Fixed for everyone. */
    @JvmStatic external fun callPort(): Int

    /** How often to emit a media frame, in milliseconds. */
    @JvmStatic external fun callFrameMs(): Long

    /** Largest encoded audio frame one media frame can carry. */
    @JvmStatic external fun callPayloadLen(): Int

    /** Places a call — a video call if [video] — filling the 16-byte id and 32-byte secret arrays. `now` is in seconds. */
    @JvmStatic external fun enginePlaceCall(
        engineHandle: Long,
        fingerprint: ByteArray,
        onionAddress: String,
        port: Int,
        video: Boolean,
        now: Long,
        outCallId: ByteArray,
        outMediaSecret: ByteArray,
    ): Boolean

    /**
     * Answers a call, returning the caller's address, or "" on failure.
     * `outPortAndVideo[0]` gets the port and `[1]` is 1 for a video call.
     */
    @JvmStatic external fun engineAnswerCall(
        engineHandle: Long,
        fingerprint: ByteArray,
        outCallId: ByteArray,
        outMediaSecret: ByteArray,
        outPortAndVideo: IntArray,
    ): String

    /**
     * Adds a contact to the call this engine hosts (D-053), filling the id and
     * secret arrays. Returns a [VoidStatus] code: `TOO_LARGE` when it is full.
     */
    @JvmStatic external fun engineAddToCall(
        engineHandle: Long,
        fingerprint: ByteArray,
        onionAddress: String,
        port: Int,
        now: Long,
        outCallId: ByteArray,
        outMediaSecret: ByteArray,
    ): Int

    /** How many more people the call this engine hosts can take. */
    @JvmStatic external fun engineCallRoom(engineHandle: Long): Int

    /** Ends a call. `reason` matches [CallEndReason.code]. */
    @JvmStatic external fun engineEndCall(engineHandle: Long, fingerprint: ByteArray, reason: Int): Boolean

    /** The caller saw the callee's first authenticated frame: the call is answered. */
    @JvmStatic external fun engineMarkCallConnected(engineHandle: Long, fingerprint: ByteArray): Boolean

    /** Drains call events; parse with [CallEvent.parseAll]. */
    @JvmStatic external fun engineTakeCallEvents(engineHandle: Long): ByteArray

    // --- video calls (D-033) ------------------------------------------------
    //
    // Encoded H.264 units (Annex B, parameter sets before every keyframe — the
    // apps' agreement; the core never parses them) cross as byte arrays, the
    // way encoded audio does. The lanes, the padding and the keyframe
    // bookkeeping are the core's.

    /** Queue one encoded unit. Returns the [VoidStatus] ordinal: 0 queued, 2 dropped — encode a keyframe next. */
    @JvmStatic external fun callVideoPush(
        mediaHandle: Long,
        data: ByteArray,
        keyframe: Boolean,
        rotation: Int,
        timestampMs: Int,
    ): Int

    /**
     * The next whole unit the other end sent, or an empty array. Framed as
     * `u8(flags: bit 0 keyframe) | u8(rotation) | u32 LE(timestamp_ms) | data`.
     */
    @JvmStatic external fun callVideoTake(mediaHandle: Long): ByteArray

    /** Whether the next encoded frame should be a keyframe. */
    @JvmStatic external fun callVideoNeedsKeyframe(mediaHandle: Long): Boolean

    /** Tell the other end the camera is on or off. The wire is the same size either way. */
    @JvmStatic external fun callVideoSetCamera(mediaHandle: Long, on: Boolean)

    /** Whether the other end says its camera is off. */
    @JvmStatic external fun callVideoPeerCameraOff(mediaHandle: Long): Boolean

    /** What the user must also be told before a video call. From the core, so it cannot drift. */
    @JvmStatic external fun callVideoDisclosure(): String

    // --- attachments (D-032) ------------------------------------------------
    //
    // A file crosses as a path; its token and key stay in the core's handle and
    // the encrypted database. Upload and download block for the whole
    // transfer — never on the main thread or the engine's.

    /** The largest file Void sends, in bytes. */
    @JvmStatic external fun attachmentMaxBytes(): Long

    /** Seal the file at [path] for sending. 0 on failure; `outStatus[0]` gets the [VoidStatus] ordinal. */
    @JvmStatic external fun enginePrepareAttachment(
        engineHandle: Long,
        path: String,
        name: String,
        mime: String,
        width: Int,
        height: Int,
        caption: String,
        outStatus: IntArray,
    ): Long

    /** The attachment's 16-byte id, its relay address. */
    @JvmStatic external fun attachmentId(handle: Long): ByteArray

    /** Chunks done in the high 32 bits, chunks in all in the low 32. Any thread. */
    @JvmStatic external fun attachmentProgress(handle: Long): Long

    @JvmStatic external fun attachmentCancel(handle: Long)

    @JvmStatic external fun attachmentFree(handle: Long)

    /** Upload over a circuit of its own. Blocks. Returns the [VoidStatus] ordinal. */
    @JvmStatic external fun attachmentUpload(torHandle: Long, onionAddress: String, port: Int, handle: Long): Int

    /** Download over a circuit of its own, every chunk checked. Blocks. Returns the [VoidStatus] ordinal. */
    @JvmStatic external fun attachmentDownload(torHandle: Long, onionAddress: String, port: Int, handle: Long): Int

    /** Send an uploaded attachment's pointer. Returns the [VoidStatus] ordinal. */
    @JvmStatic external fun engineSendAttachment(engineHandle: Long, fingerprint: ByteArray, handle: Long, now: Long): Int

    /** A handle to an attachment in the history, by id, or 0. */
    @JvmStatic external fun engineAttachmentOpen(engineHandle: Long, id: ByteArray): Long

    /** A file this phone holds, opened into memory; empty if not here or not intact. */
    @JvmStatic external fun engineAttachmentRead(engineHandle: Long, id: ByteArray): ByteArray

    /** Write an attachment out in the clear to [destPath]. Returns the [VoidStatus] ordinal. */
    @JvmStatic external fun engineAttachmentExport(engineHandle: Long, id: ByteArray, destPath: String): Int

    /** Remove sealed copies no message points at any more. Returns the [VoidStatus] ordinal. */
    @JvmStatic external fun sweepAttachments(engineHandle: Long): Int

    // --- groups (D-035) ------------------------------------------------------
    //
    // A group's messages are sent and listed under its 32-byte id exactly as a
    // contact's are under their fingerprint: [send], [messages] and
    // [engineSendAttachment] take either.

    /** The groups this device knows; parse with [GroupSummary.parseAll]. */
    @JvmStatic external fun groups(engineHandle: Long): ByteArray

    /** Make a group of the user and the contacts packed in [members]; its id goes into [outId]. Returns the [VoidStatus] ordinal. */
    @JvmStatic external fun createGroup(engineHandle: Long, name: String, members: ByteArray, now: Long, outId: ByteArray): Int

    /** Everyone but the user, packed. Returns the [VoidStatus] ordinal. */
    @JvmStatic external fun setGroupMembers(engineHandle: Long, id: ByteArray, members: ByteArray, now: Long): Int

    @JvmStatic external fun renameGroup(engineHandle: Long, id: ByteArray, name: String, now: Long): Int

    @JvmStatic external fun leaveGroup(engineHandle: Long, id: ByteArray, now: Long): Int

    // --- connecting (D-038) ----------------------------------------------------

    /** [confirmInvite] for someone already a contact, once the user said to connect again. */
    @JvmStatic external fun confirmInviteAgain(
        engineHandle: Long,
        fetchId: ByteArray,
        localName: String,
        firstMessage: String,
        now: Long,
    ): NativeStartResult?

    /** Records still to leave this phone for one contact, or -1. */
    @JvmStatic external fun pendingRecords(engineHandle: Long, fingerprint: ByteArray): Int

    /** 1 if anything has arrived from this contact on the session the user sends on, 0 if not, -1 on error. */
    @JvmStatic external fun heardFrom(engineHandle: Long, fingerprint: ByteArray): Int

    // --- removing and blocking, history, timers (D-047) ------------------------

    @JvmStatic external fun removeContact(engineHandle: Long, fingerprint: ByteArray, deleteHistory: Boolean): Int

    @JvmStatic external fun blockContact(engineHandle: Long, fingerprint: ByteArray, deleteHistory: Boolean, now: Long): Int

    @JvmStatic external fun unblockContact(engineHandle: Long, fingerprint: ByteArray): Int

    /** Repeated `(fingerprint: 32, u64 LE blocked_at, u16 LE name length, name)`. */
    @JvmStatic external fun blockedContacts(engineHandle: Long): ByteArray

    /** [RetentionPolicy.code], or 0. */
    @JvmStatic external fun retention(engineHandle: Long): Int

    @JvmStatic external fun setRetention(engineHandle: Long, code: Int, now: Long): Int

    /** Mark a conversation read; sends a read receipt if allowed (D-051). Count changed, or -1. */
    @JvmStatic external fun markRead(engineHandle: Long, fingerprint: ByteArray): Int

    @JvmStatic external fun readReceipts(engineHandle: Long): Boolean

    @JvmStatic external fun setReadReceipts(engineHandle: Long, on: Boolean): Int

    /** [DisappearingTimer.code], for both people in the conversation. */
    @JvmStatic external fun setDisappearingTimer(engineHandle: Long, fingerprint: ByteArray, code: Int, now: Long): Int

    // --- the app PIN and the duress PIN (D-047) -------------------------------

    /** Bit 0: a PIN is set; bit 1: a duress PIN too. */
    @JvmStatic external fun pinState(engineHandle: Long): Int

    /** An empty [duress] sets none. About a second: never on the main thread. */
    @JvmStatic external fun setPin(engineHandle: Long, unlock: ByteArray, duress: ByteArray): Int

    @JvmStatic external fun clearPin(engineHandle: Long): Int

    /** [PinOutcome]'s ordinal. About a second, whatever the PIN. */
    @JvmStatic external fun checkPin(engineHandle: Long, pin: ByteArray): Int

    // --- the recovery file (D-047) -----------------------------------------------

    /** A sealed recovery file, or empty; `outStatus[0]` gets the [VoidStatus] ordinal. */
    @JvmStatic external fun engineExport(
        engineHandle: Long,
        passphrase: ByteArray,
        includeMessages: Boolean,
        outStatus: IntArray,
    ): ByteArray

    /** Restore over a fresh, unused Void; the handle, or 0 with `outStatus[0]` saying why. */
    @JvmStatic external fun engineImport(
        dataDir: String,
        kek: ByteArray,
        backing: Int,
        archive: ByteArray,
        passphrase: ByteArray,
        nowMs: Long,
        outStatus: IntArray,
    ): Long

    // --- profile pictures (D-042) ----------------------------------------------

    /** This user's 32-byte fingerprint, or empty. */
    @JvmStatic external fun ownFingerprint(engineHandle: Long): ByteArray

    /** An uploaded attachment as the user's picture, or 0 to remove it. Returns the [VoidStatus] ordinal. */
    @JvmStatic external fun setProfilePicture(engineHandle: Long, attachmentHandle: Long, now: Long): Int

    /** Send the user's picture to one contact just made. */
    @JvmStatic external fun sendProfilePicture(engineHandle: Long, fingerprint: ByteArray, now: Long): Int

    /** 49-byte entries: owner (32), attachment id (16), 1 if held here. */
    @JvmStatic external fun profilePictures(engineHandle: Long): ByteArray

    /** Fingerprints, 32 bytes each, whose picture changed since last asked. */
    @JvmStatic external fun takeProfileChanges(engineHandle: Long): ByteArray

    // --- switching a voice call to video (D-041) ---------------------------------

    @JvmStatic external fun callMediaPeerCanSwitch(mediaHandle: Long): Boolean

    /** The [VoidStatus] ordinal: OK once under way, FAILED if they can't take it. */
    @JvmStatic external fun callVideoStartSending(mediaHandle: Long): Int

    @JvmStatic external fun callMediaSendsVideo(mediaHandle: Long): Boolean

    @JvmStatic external fun callMediaReceivesVideo(mediaHandle: Long): Boolean

    /** The protocol version number, for the about screen. */
    @JvmStatic external fun protocolVersion(): Int
}

// --- parsing -----------------------------------------------------------------

/**
 * Reads the fixed-layout encodings `void-ffi` documents on each function.
 *
 * Every read is bounds-checked and returns `null` past the end, so a short or
 * malformed buffer stops parsing rather than throwing: this is the most
 * attacker-adjacent parsing on this side of the boundary, and dropping the tail
 * is always safe where an exception on the UI thread is not.
 */
class ByteReader(private val bytes: ByteArray) {
    private var position = 0

    val isAtEnd: Boolean get() = position >= bytes.size

    fun u8(): Int? = take(1)?.let { bytes[it].toInt() and 0xff }

    fun u16(): Int? = take(2)?.let { le(it, 2).toInt() }

    fun u32(): Long? = take(4)?.let { le(it, 4) }

    fun u64(): Long? = take(8)?.let { le(it, 8) }

    fun bytes(count: Int): ByteArray? = take(count)?.let { bytes.copyOfRange(it, it + count) }

    fun string(count: Int): String? = take(count)?.let { String(bytes, it, count, Charsets.UTF_8) }

    /** Advance past `count` bytes, returning where they started, or null if they are not all there. */
    private fun take(count: Int): Int? {
        if (count < 0 || count > bytes.size - position) return null
        val start = position
        position += count
        return start
    }

    private fun le(start: Int, count: Int): Long {
        var value = 0L
        for (i in count - 1 downTo 0) {
            value = (value shl 8) or (bytes[start + i].toLong() and 0xff)
        }
        return value
    }
}

/** A u32 length as an Int, refusing one too large to be real. */
private fun Long.asLength(): Int? = if (this in 0..Int.MAX_VALUE) toInt() else null

// --- contacts and invitations ------------------------------------------------

/** Why an invitation the user opened could not be used. */
enum class InviteFailure {
    EXPIRED, INVALID, TIMED_OUT;

    /** FR-UI-03: plain language, and a next step. */
    val explanation: String
        get() = when (this) {
            EXPIRED -> "This invitation has expired. Ask them for a new one."
            INVALID -> "This invitation couldn't be read. Ask them to send it again."
            TIMED_OUT ->
                "Their invitation never arrived. They may be offline, or someone else already " +
                    "used it. Ask them for a new one."
        }
}

/** Something that happened to a contact or an invitation. */
sealed class ContactEvent {
    /** Someone accepted one of our invitations. They are a contact now. */
    class Added(val inviteId: ByteArray, val fingerprint: ByteArray, val name: String, val firstMessage: String) :
        ContactEvent()

    /** One of our invitations expired unaccepted. */
    class InviteExpired(val inviteId: ByteArray) : ContactEvent()

    /** An invitation the user opened arrived and verified. Show who it is from, then confirm. */
    class InviteReady(val fetchId: ByteArray, val fingerprint: ByteArray, val inviterName: String) : ContactEvent()

    /** An invitation the user opened could not be used. */
    class InviteFailed(val fetchId: ByteArray, val reason: InviteFailure) : ContactEvent()

    /** A contact confirmed the session the user sends on: whoever the user connected with has them now (D-038). */
    class Confirmed(val fingerprint: ByteArray) : ContactEvent()

    /** Something shown about a contact changed: they set the disappearing timer (D-047). */
    class Changed(val fingerprint: ByteArray) : ContactEvent()

    /** Messages were deleted — expired, or a history cleared (D-047). */
    data object HistoryChanged : ContactEvent()

    companion object {
        /** Layout documented on `void_ffi::void_engine_take_contact_events`. */
        fun parseAll(buf: ByteArray): List<ContactEvent> {
            val reader = ByteReader(buf)
            val out = mutableListOf<ContactEvent>()
            while (!reader.isAtEnd) {
                val kind = reader.u8() ?: break
                val id = reader.bytes(16) ?: break
                val fingerprint = reader.bytes(32) ?: break
                val name = reader.u16()?.let { reader.string(it) } ?: break
                val message = reader.u32()?.asLength()?.let { reader.string(it) } ?: break
                out.add(
                    when (kind) {
                        1 -> Added(id, fingerprint, name, message)
                        2 -> InviteExpired(id)
                        3 -> InviteReady(id, fingerprint, name)
                        4 -> InviteFailed(id, InviteFailure.EXPIRED)
                        5 -> InviteFailed(id, InviteFailure.INVALID)
                        6 -> InviteFailed(id, InviteFailure.TIMED_OUT)
                        7 -> Confirmed(fingerprint)
                        8 -> Changed(fingerprint)
                        9 -> HistoryChanged
                        // A kind from a newer core: every event is the same
                        // shape, so skip it and keep the rest.
                        else -> continue
                    },
                )
            }
            return out
        }
    }
}

/** A file in the history, as `void_engine_messages` describes it. Never its key. */
data class AttachmentInfo(
    /** Its relay address, which is how the core names it. */
    val id: ByteArray,
    val size: Long,
    val width: Int,
    val height: Int,
    val name: String,
    val mime: String,
    /** Whether this phone holds the sealed copy, so it can be opened now. */
    val isLocal: Boolean,
) {
    val key: String get() = id.toHex()
    val isImage: Boolean get() = mime.startsWith("image/")
    val isVideo: Boolean get() = mime.startsWith("video/")
    val isAudio: Boolean get() = mime.startsWith("audio/")

    override fun equals(other: Any?): Boolean =
        other is AttachmentInfo && id.contentEquals(other.id) && isLocal == other.isLocal &&
            name == other.name && size == other.size

    override fun hashCode(): Int = id.contentHashCode() * 31 + isLocal.hashCode()
}

/** Who wrote a message in a group. */
class MessageAuthor(val fingerprint: ByteArray, val name: String) {
    val key: String get() = fingerprint.toHex()

    override fun equals(other: Any?): Boolean =
        other is MessageAuthor && fingerprint.contentEquals(other.fingerprint) && name == other.name

    override fun hashCode(): Int = fingerprint.contentHashCode() * 31 + name.hashCode()
}

/** One message from the stored history. */
data class StoredMessage(
    /** The engine's record id: stable for the message's life. */
    val id: Long,
    val isOutgoing: Boolean,
    val delivery: DeliveryState,
    val timestampSeconds: Long,
    /** The message, or a file's caption. */
    val text: String,
    val attachment: AttachmentInfo? = null,
    /** In a group, who wrote it. */
    val author: MessageAuthor? = null,
    /** A line about a group itself — "Ada added Cal" — not something said. */
    val isNotice: Boolean = false,
) {
    companion object {
        /** Layout documented on `void_ffi::void_engine_messages`. */
        fun parseAll(buf: ByteArray): List<StoredMessage> {
            val reader = ByteReader(buf)
            val out = mutableListOf<StoredMessage>()
            while (!reader.isAtEnd) {
                val id = reader.u64() ?: break
                val direction = reader.u8() ?: break
                val delivery = reader.u8() ?: break
                val timestamp = reader.u64() ?: break
                val text = reader.u32()?.asLength()?.let { reader.string(it) } ?: break
                val kind = reader.u8() ?: break
                var attachment: AttachmentInfo? = null
                if (kind == 1) {
                    val fileId = reader.bytes(16) ?: break
                    val size = reader.u64() ?: break
                    val width = reader.u16() ?: break
                    val height = reader.u16() ?: break
                    val name = reader.u16()?.let { reader.string(it) } ?: break
                    val mime = reader.u16()?.let { reader.string(it) } ?: break
                    val local = reader.u8() ?: break
                    attachment = AttachmentInfo(fileId, size, width, height, name, mime, local == 1)
                } else if (kind != 0) {
                    break
                }
                // 0 an ordinary message, 1 a notice about a group, 2 a group
                // post followed by its author (D-035).
                val group = reader.u8() ?: break
                var author: MessageAuthor? = null
                when (group) {
                    0, 1 -> {}
                    2 -> {
                        val fingerprint = reader.bytes(32) ?: break
                        val name = reader.u16()?.let { reader.string(it) } ?: break
                        author = MessageAuthor(fingerprint, name)
                    }
                    else -> break
                }
                val notice = group == 1
                out.add(
                    StoredMessage(
                        id, direction == 1, DeliveryState.fromCode(delivery), timestamp, text, attachment,
                        author = author, isNotice = notice,
                    ),
                )
            }
            return out
        }
    }
}

// --- calls -------------------------------------------------------------------

/** Why a call ended. Mirrors `void_proto::call::EndReason`. */
enum class CallEndReason(val code: Int) {
    HUNG_UP(1),
    DECLINED(2),
    MISSED(3),
    FAILED(4),
    BUSY(5);

    /** Plain language for the UI, per FR-UI-03. No codes shown to a person. */
    val plainLanguage: String
        get() = when (this) {
            HUNG_UP -> "Call ended."
            DECLINED -> "They declined."
            MISSED -> "No answer."
            FAILED -> "The connection didn't hold."
            BUSY -> "They're on another call."
        }

    companion object {
        fun from(code: Int): CallEndReason =
            entries.firstOrNull { it.code == code } ?: FAILED
    }
}

/** Something that happened to a call. */
sealed class CallEvent {
    abstract val fingerprint: ByteArray
    abstract val callId: ByteArray

    class Incoming(
        override val fingerprint: ByteArray,
        override val callId: ByteArray,
        val address: String,
        val port: Int,
        val video: Boolean,
        /** One leg of a group call (D-053). */
        val group: Boolean = false,
    ) : CallEvent()

    /** Who else is on the group call [fingerprint] hosts (D-053), as the host named them. */
    class Roster(
        override val fingerprint: ByteArray,
        override val callId: ByteArray,
        val members: List<Pair<ByteArray, String>>,
    ) : CallEvent()

    class Answered(override val fingerprint: ByteArray, override val callId: ByteArray) : CallEvent()

    class Ended(
        override val fingerprint: ByteArray,
        override val callId: ByteArray,
        val reason: CallEndReason,
    ) : CallEvent()

    /**
     * A call that never rang here: it arrived too late to be live, or this
     * device was already on a call. Worth showing in the conversation.
     */
    class Missed(override val fingerprint: ByteArray, override val callId: ByteArray) : CallEvent()

    companion object {
        /**
         * Parse what [VoidCore.engineTakeCallEvents] returned. Layout, per
         * event, matching `void_ffi::void_engine_take_call_events`:
         *
         *   u8(kind) | 32 fingerprint | 16 call_id | u8(reason)
         *   | u32 LE(address_len) | address | u16 LE(port) | u8(flags: bit 0 video)
         */
        fun parseAll(buf: ByteArray): List<CallEvent> {
            val reader = ByteReader(buf)
            val out = mutableListOf<CallEvent>()
            while (!reader.isAtEnd) {
                val kind = reader.u8() ?: break
                val fingerprint = reader.bytes(32) ?: break
                val callId = reader.bytes(16) ?: break
                val reason = reader.u8() ?: break
                val addressBytes = reader.u32()?.asLength()?.let { reader.bytes(it) } ?: break
                val address = String(addressBytes, Charsets.UTF_8)
                val port = reader.u16() ?: break
                val flags = reader.u8() ?: break
                out.add(
                    when (kind) {
                        1 -> Incoming(fingerprint, callId, address, port, flags and 1 != 0, flags and 2 != 0)
                        5 -> Roster(fingerprint, callId, parseRoster(addressBytes))
                        2 -> Answered(fingerprint, callId)
                        3 -> Ended(fingerprint, callId, CallEndReason.from(reason))
                        4 -> Missed(fingerprint, callId)
                        else -> return out
                    },
                )
            }
            return out
        }

        /** u8(n) || n × (32 fingerprint || u8(len) || name). */
        private fun parseRoster(bytes: ByteArray): List<Pair<ByteArray, String>> {
            val reader = ByteReader(bytes)
            val count = reader.u8() ?: return emptyList()
            val members = mutableListOf<Pair<ByteArray, String>>()
            repeat(count) {
                val fp = reader.bytes(32) ?: return members
                val length = reader.u8() ?: return members
                val name = reader.string(length) ?: return members
                members += fp to name
            }
            return members
        }
    }
}

/** What one media receive produced. Mirrors `VoidMediaRecv`. */
sealed class MediaReceive {
    /** Authenticated audio. Play it. */
    class Audio(val frame: ByteArray) : MediaReceive()

    /** An authenticated frame of silence: nothing to play, but proof the other end is there. */
    data object Silence : MediaReceive()

    /** Nothing usable within two seconds. Many in a row mean a stall. */
    data object Nothing : MediaReceive()

    /** The connection is gone, or was closed. End the call. */
    data object Closed : MediaReceive()
}

// --- native result shapes ----------------------------------------------------
//
// JNI returns compound results by constructing one of these directly (see
// void-jni's `find_and_new_object`) rather than through multiple out
// parameters. Their constructors are called only from native code, which is
// why proguard-rules.pro keeps them.

class NativeInviteResult(val link: String, val inviteId: ByteArray)

/** `status` matches [VoidStatus]'s ordinals; `fetchId` is empty unless OK. */
class NativeOpenResult(val status: Int, val fetchId: ByteArray)

/** `status` matches [VoidStatus]'s ordinals; `fingerprint` is empty unless OK. */
class NativeStartResult(val status: Int, val fingerprint: ByteArray)

/** `status` matches [VoidStatus]'s ordinals. */
class NativeSendResult(val status: Int, val messageId: Long)

/** `outcome` matches `VoidTickOutcome`'s ordinals; `messages` is populated only when retrieved. */
class NativeTickResult(val outcome: Int, val messages: ByteArray)

/** Mirrors `void_ffi::VoidStatus`. */
enum class VoidStatus {
    OK, BAD_ARGUMENT, FAILED, OFFLINE, KEY_CHANGED, LOCKED, INTERNAL, EXPIRED, ALREADY_CONNECTED, OWN_INVITE,
    WRONG_RELAY, TOO_LARGE, CANCELLED, NOT_IN_GROUP, BLOCKED, BAD_PASSPHRASE;

    companion object {
        fun from(ordinal: Int): VoidStatus = entries.getOrElse(ordinal) { FAILED }
    }
}

/** Mirrors `void_ffi::VoidPinOutcome`. */
enum class PinOutcome {
    UNLOCK, DURESS, WRONG, ERROR;

    companion object {
        fun from(ordinal: Int): PinOutcome = entries.getOrElse(ordinal) { ERROR }
    }
}

/**
 * What is actually protecting the keys on this device.
 *
 * NFR-COMP-02: "StrongBox preferred with a documented TEE fallback and the
 * difference surfaced in the UI." A device that fell back to a software-backed
 * TEE is weaker, and the user is entitled to know that rather than seeing the
 * same reassuring padlock either way. [KeyVault] reports which one the key
 * actually landed in.
 */
enum class VaultBacking(val raw: Int) {
    STRONG_BOX(1),
    TEE(2),
    SOFTWARE(3);

    val userDescription: String
        get() = VoidCore.vaultBackingDescription(raw)

    val isHardwareBacked: Boolean
        get() = this != SOFTWARE
}

/**
 * How verified a contact is (FR-DISC-04, FR-DISC-05).
 *
 * Three states with no "probably fine" middle. A changed key blocks messaging
 * rather than warning about it, and that is enforced in the Rust engine — this
 * enum only decides how to say so.
 */
enum class TrustState {
    UNVERIFIED,
    VERIFIED,
    KEY_CHANGED;

    val canSend: Boolean get() = this != KEY_CHANGED

    /** FR-UI-03: plain language, no jargon the user must learn. */
    val statusLine: String
        get() = when (this) {
            UNVERIFIED -> "Not verified yet"
            VERIFIED -> "Verified in person"
            KEY_CHANGED -> "Their security code changed"
        }

    val guidance: String
        get() = when (this) {
            UNVERIFIED ->
                "Anyone could be at the other end of this conversation. Compare security " +
                    "codes with them in person or on a call you trust."
            VERIFIED ->
                "You compared security codes with this person. Messages are for them alone."
            KEY_CHANGED ->
                "This can happen if they reinstalled Void or switched devices. It can also " +
                    "mean someone is intercepting this conversation. Messaging is paused " +
                    "until you check with them through another channel."
        }
}

/** Per-message delivery state (NFR-REL-04). */
enum class DeliveryState {
    QUEUED, DEPOSITED, COLLECTED, FAILED, RECEIVED,

    /** Outgoing: they have seen it. Incoming: this user has (D-051). */
    READ;

    /**
     * FR-UI-03: plain language, and never "sent" for something that is only
     * queued. A user deciding whether their message got out needs the
     * difference.
     */
    val label: String
        get() = when (this) {
            QUEUED -> "Waiting to send"
            DEPOSITED -> "Sent"
            COLLECTED -> "Delivered"
            FAILED -> "Could not send"
            RECEIVED -> ""
            READ -> "Read"
        }

    companion object {
        /** The byte `void_engine_messages` encodes. */
        fun fromCode(code: Int): DeliveryState = when (code) {
            0 -> QUEUED
            1 -> DEPOSITED
            2 -> COLLECTED
            3 -> FAILED
            5 -> READ
            else -> RECEIVED
        }
    }
}

/** Retention policy (FR-STOR-04). [code] is the core's (`void_engine_set_retention`). */
enum class RetentionPolicy(val code: Int) {
    ONE_DAY(1), ONE_WEEK(2), THIRTY_DAYS(3), ONE_YEAR(4), FOREVER(5);

    val label: String
        get() = when (this) {
            ONE_DAY -> "24 hours"
            ONE_WEEK -> "7 days"
            THIRTY_DAYS -> "30 days"
            ONE_YEAR -> "1 year"
            FOREVER -> "Keep until I delete them"
        }

    /** Non-negotiable #8: every option states its cost, not just its benefit. */
    val consequence: String
        get() = when (this) {
            FOREVER ->
                "Messages stay on this phone until you delete them. If your phone is taken " +
                    "while unlocked, everything is there."
            else ->
                "Messages are deleted from this phone automatically. Once deleted they cannot " +
                    "be recovered, by you or by anyone else."
        }

    companion object {
        /**
         * FR-STOR-04: "with the shortest options presented first".
         *
         * The ordering is the requirement, so it lives here rather than in a
         * layout file that could be reordered during a redesign.
         */
        val ordered: List<RetentionPolicy> =
            listOf(ONE_DAY, ONE_WEEK, THIRTY_DAYS, ONE_YEAR, FOREVER)

        /** FR-STOR-04's default. */
        val default: RetentionPolicy = THIRTY_DAYS

        fun fromCode(code: Int): RetentionPolicy? = entries.firstOrNull { it.code == code }
    }
}

/** A conversation's disappearing-message timer (FR-MSG-09, D-047). [code] is the core's. */
enum class DisappearingTimer(val code: Int) {
    OFF(0), ONE_HOUR(1), ONE_DAY(2), ONE_WEEK(3), THIRTY_DAYS(4);

    val label: String
        get() = when (this) {
            OFF -> "Off"
            ONE_HOUR -> "1 hour"
            ONE_DAY -> "1 day"
            ONE_WEEK -> "1 week"
            THIRTY_DAYS -> "30 days"
        }

    companion object {
        /** Shortest first, off last — the same order as the history setting. */
        val ordered: List<DisappearingTimer> = listOf(ONE_HOUR, ONE_DAY, ONE_WEEK, THIRTY_DAYS, OFF)

        fun fromCode(code: Int): DisappearingTimer = entries.firstOrNull { it.code == code } ?: OFF
    }
}

// --- groups (D-035) ------------------------------------------------------------

class GroupMember(val fingerprint: ByteArray, val name: String, val isContact: Boolean) {
    val key: String get() = fingerprint.toHex()

    override fun equals(other: Any?): Boolean =
        other is GroupMember && fingerprint.contentEquals(other.fingerprint) && name == other.name &&
            isContact == other.isContact

    override fun hashCode(): Int = fingerprint.contentHashCode() * 31 + name.hashCode()
}

/** A group conversation, as the core describes it. */
class GroupSummary(
    val id: ByteArray,
    val name: String,
    /** Whether the user is still in it. */
    val isActive: Boolean,
    /** Whether the user made it, and so can rename it and change members. */
    val isAdmin: Boolean,
    /** The admin first. */
    val members: List<GroupMember>,
) {
    val key: String get() = id.toHex()

    /** Its name, or — for one made without a name — who is in it. */
    val title: String
        get() {
            if (name.isNotEmpty()) return name
            val others = members.filter { it.name != "You" }.map { it.name }
            return if (others.isEmpty()) "Group" else others.joinToString(", ")
        }

    /** How many are in it, or that the user left — words, not only a colour (FR-UI-03). */
    val description: String
        get() = when {
            !isActive -> "You left this group"
            members.size == 1 -> "1 member"
            else -> "${members.size} members"
        }

    override fun equals(other: Any?): Boolean =
        other is GroupSummary && id.contentEquals(other.id) && name == other.name && isActive == other.isActive &&
            isAdmin == other.isAdmin && members == other.members

    override fun hashCode(): Int = id.contentHashCode()

    companion object {
        /** Layout documented on `void_ffi::void_engine_groups`. */
        fun parseAll(buf: ByteArray): List<GroupSummary> {
            val reader = ByteReader(buf)
            val out = mutableListOf<GroupSummary>()
            while (!reader.isAtEnd) {
                val id = reader.bytes(32) ?: break
                val flags = reader.u8() ?: break
                val name = reader.u16()?.let { reader.string(it) } ?: break
                val count = reader.u8() ?: break
                val members = mutableListOf<GroupMember>()
                repeat(count) {
                    val fingerprint = reader.bytes(32) ?: return out
                    val contact = reader.u8() ?: return out
                    val memberName = reader.u16()?.let { reader.string(it) } ?: return out
                    members.add(GroupMember(fingerprint, memberName, contact == 1))
                }
                out.add(GroupSummary(id, name, flags and 1 != 0, flags and 2 != 0, members))
            }
            return out
        }
    }
}

/** Someone the user blocked (D-047). */
class BlockedContact(val fingerprint: ByteArray, val name: String, val blockedAtSeconds: Long) {
    val key: String get() = fingerprint.toHex()

    companion object {
        fun parseAll(buf: ByteArray): List<BlockedContact> {
            val reader = ByteReader(buf)
            val out = mutableListOf<BlockedContact>()
            while (!reader.isAtEnd) {
                val fingerprint = reader.bytes(32) ?: break
                val at = reader.u64() ?: break
                val name = reader.u16()?.let { reader.string(it) } ?: break
                out.add(BlockedContact(fingerprint, name, at))
            }
            return out
        }
    }
}

/** A profile picture this device knows of (D-042): whose, and the attachment that holds it. */
class ProfilePicture(val owner: ByteArray, val id: ByteArray, val isLocal: Boolean) {
    val ownerKey: String get() = owner.toHex()

    companion object {
        fun parseAll(buf: ByteArray): List<ProfilePicture> {
            val reader = ByteReader(buf)
            val out = mutableListOf<ProfilePicture>()
            while (!reader.isAtEnd) {
                val owner = reader.bytes(32) ?: break
                val id = reader.bytes(16) ?: break
                val local = reader.u8() ?: break
                out.add(ProfilePicture(owner, id, local == 1))
            }
            return out
        }
    }
}

/** Whether a PIN is set, and a duress PIN with it (D-047). */
data class PinState(val hasPin: Boolean, val hasDuressPin: Boolean)

/** What a PIN typed at the lock screen is. */
enum class PinCheck { UNLOCK, DURESS, WRONG }
