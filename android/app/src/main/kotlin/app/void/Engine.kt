package app.void

import java.io.File

/**
 * The instance-level wrapper around [VoidCore]'s raw JNI handles — the
 * Kotlin analogue of `ios/Void/VoidCore.swift`'s `VoidCore` class. [VoidCore]
 * itself stays the thin `external fun` surface (and the home for the
 * identity/text functions that need no handle); this is where a live engine
 * handle becomes an idiomatic Kotlin API.
 *
 * Every method can block, so none may run on the main thread; [AppState] runs
 * them all on one dedicated thread.
 */
class Engine private constructor(private var handle: Long) {

    val fingerprintWords: String get() = VoidCore.fingerprintWords(handle)
    val fingerprintNumbers: String get() = VoidCore.fingerprintNumbers(handle)

    /** The Tor client this engine's transport was built from, kept alive as long as the engine. */
    private var attachedTor: TorHandle? = null

    fun close() {
        if (handle != 0L) {
            VoidCore.engineFree(handle)
            handle = 0L
        }
    }

    // --- invitations (FR-DISC-01, FR-DISC-02) ------------------------------

    data class CreatedInvite(val link: String, val id: ByteArray)

    /**
     * Make an invitation and return its short `void://i/` link — one QR code —
     * with the id that names it in [takeContactEvents].
     *
     * The engine parks the invitation on [relay] through its outbox and
     * watches for its acceptance on its own schedule; there is nothing to
     * poll. [myLabel] travels inside the encrypted invitation and is shown to
     * whoever opens it. [contactLabel] never leaves this device: it becomes the
     * name of whoever accepts. `now` and `ttlSeconds` are in seconds.
     */
    fun createInvite(relay: String, myLabel: String, contactLabel: String, now: Long, ttlSeconds: Long): CreatedInvite {
        val result = VoidCore.createInvite(handle, relay.toByteArray(Charsets.UTF_8), myLabel, contactLabel, now, ttlSeconds)
            ?: throw VoidException(VoidStatus.FAILED)
        return CreatedInvite(result.link, result.inviteId)
    }

    /** Withdraw an invitation. A handshake sent against it is never answered. */
    fun cancelInvite(id: ByteArray): Boolean = VoidCore.cancelInvite(handle, id)

    /**
     * Records of an outstanding invitation still to be parked on the relay:
     * 0 means whoever opens it can collect it now; `null` once it has been
     * accepted, has expired, or was cancelled.
     */
    fun inviteUploadRemaining(id: ByteArray): Int? = VoidCore.inviteStatus(handle, id).takeIf { it >= 0 }

    /**
     * Open an invitation someone gave the user — scanned or pasted — and start
     * collecting it. Returns the id its ready or failed event will carry.
     */
    fun openInvite(link: String, now: Long): ByteArray {
        val result = VoidCore.openInvite(handle, link, now) ?: throw VoidException(VoidStatus.FAILED)
        val status = VoidStatus.from(result.status)
        if (status != VoidStatus.OK) throw VoidException(status)
        return result.fetchId
    }

    /**
     * Connect using an invitation reported ready. [localName] may be empty to
     * keep the name it carried; [firstMessage] may be empty. Returns the new
     * contact's fingerprint.
     */
    fun confirmInvite(fetchId: ByteArray, localName: String, firstMessage: String, now: Long): ByteArray {
        val result = VoidCore.confirmInvite(handle, fetchId, localName, firstMessage, now)
            ?: throw VoidException(VoidStatus.FAILED)
        val status = VoidStatus.from(result.status)
        if (status != VoidStatus.OK) throw VoidException(status)
        return result.fingerprint
    }

    /** Stop waiting for an invitation the user opened. */
    fun cancelFetch(fetchId: ByteArray) {
        VoidCore.cancelFetch(handle, fetchId)
    }

    /** Everything that happened to contacts and invitations since the last drain. */
    fun takeContactEvents(): List<ContactEvent> = ContactEvent.parseAll(VoidCore.takeContactEvents(handle))

    // --- settings and names ------------------------------------------------------

    /** The name the user puts on invitations. Stored in the encrypted database. */
    val inviteName: String get() = VoidCore.inviteName(handle)

    fun setInviteName(name: String) {
        if (!VoidCore.setInviteName(handle, name)) throw VoidException(VoidStatus.FAILED)
    }

    /** Whether the user has been through the protection screen on this device (FR-UI-05). */
    val protectionAcknowledged: Boolean get() = VoidCore.protectionAcknowledged(handle)

    fun acknowledgeProtection() {
        if (!VoidCore.acknowledgeProtection(handle)) throw VoidException(VoidStatus.FAILED)
    }

    /** Change the name this device shows for a contact. Never transmitted. */
    fun renameContact(fingerprint: ByteArray, name: String) {
        val status = VoidStatus.from(VoidCore.renameContact(handle, fingerprint, name))
        if (status != VoidStatus.OK) throw VoidException(status)
    }

    // --- sending and receiving -----------------------------------------------

    /** Queues a message. Transmission happens on the scheduler's own timing (FR-MSG-06) via [tick]. */
    fun send(fingerprint: ByteArray, text: String, now: Long): Long {
        val result = VoidCore.send(handle, fingerprint, text, now) ?: throw VoidException(VoidStatus.FAILED)
        val status = VoidStatus.from(result.status)
        if (status != VoidStatus.OK) throw VoidException(status)
        return result.messageId
    }

    sealed class TickResult {
        data object Waiting : TickResult()
        data object SentPadding : TickResult()
        data object Deposited : TickResult()
        data object Refused : TickResult()
        class Retrieved(val messages: List<Pair<ByteArray, String>>) : TickResult()
        data object Offline : TickResult()
    }

    /**
     * Advances the scheduler by one tick (FR-MSG-06). Call on a repeating
     * timer; every call takes the same observable time regardless of
     * whether it carries real traffic.
     */
    fun tick(nowMs: Long): TickResult {
        val result = VoidCore.tick(handle, nowMs) ?: return TickResult.Offline
        return when (result.outcome) {
            0 -> TickResult.Waiting
            1 -> TickResult.SentPadding
            2 -> TickResult.Deposited
            3 -> TickResult.Refused
            4 -> TickResult.Retrieved(decodeReceivedMessages(result.messages))
            else -> TickResult.Offline
        }
    }

    private fun decodeReceivedMessages(bytes: ByteArray): List<Pair<ByteArray, String>> {
        val reader = ByteReader(bytes)
        val out = mutableListOf<Pair<ByteArray, String>>()
        while (!reader.isAtEnd) {
            val fp = reader.bytes(32) ?: break
            val length = reader.u32() ?: break
            if (length > Int.MAX_VALUE) break
            val text = reader.string(length.toInt()) ?: break
            out.add(fp to text)
        }
        return out
    }

    /** The stored history with one contact, oldest first. */
    fun messages(fingerprint: ByteArray): List<StoredMessage> =
        StoredMessage.parseAll(VoidCore.messages(handle, fingerprint))

    // --- contacts --------------------------------------------------------------

    class ContactSummary(
        val fingerprint: ByteArray,
        val trust: TrustState,
        val name: String,
        /** The conversation's disappearing-message timer (D-047). */
        val timer: DisappearingTimer = DisappearingTimer.OFF,
        /**
         * Restored from a recovery file and not reconnected yet: nothing can be
         * sent until one of you shares a new invitation (D-047).
         */
        val needsReconnecting: Boolean = false,
    ) {
        /** Hex of the fingerprint: a stable map key, since arrays compare by identity. */
        val key: String get() = fingerprint.toHex()

        fun withTrust(trust: TrustState) = ContactSummary(fingerprint, trust, name, timer, needsReconnecting)
    }

    /** The contact list, for the conversation list screen. */
    fun contacts(): List<ContactSummary> {
        val reader = ByteReader(VoidCore.contacts(handle))
        val out = mutableListOf<ContactSummary>()
        while (!reader.isAtEnd) {
            val fp = reader.bytes(32) ?: break
            val trust = when (reader.u8() ?: break) {
                1 -> TrustState.VERIFIED
                2 -> TrustState.KEY_CHANGED
                else -> TrustState.UNVERIFIED
            }
            val name = reader.u16()?.let { reader.string(it) } ?: break
            val timer = reader.u8() ?: break
            val flags = reader.u8() ?: break
            out.add(ContactSummary(fp, trust, name, DisappearingTimer.fromCode(timer), flags and 1 != 0))
        }
        return out
    }

    fun markVerified(fingerprint: ByteArray) {
        if (!VoidCore.markVerified(handle, fingerprint)) throw VoidException(VoidStatus.FAILED)
    }

    fun acknowledgeKeyChange(fingerprint: ByteArray) {
        if (!VoidCore.acknowledgeKeyChange(handle, fingerprint)) throw VoidException(VoidStatus.FAILED)
    }

    fun revokeContact(fingerprint: ByteArray) {
        if (!VoidCore.revokeContact(handle, fingerprint)) throw VoidException(VoidStatus.FAILED)
    }

    /** Remove a contact; with [deleteHistory], every message with them too. They are not told. */
    fun removeContact(fingerprint: ByteArray, deleteHistory: Boolean) =
        check(VoidCore.removeContact(handle, fingerprint, deleteHistory))

    /** Remove a contact and refuse any connection from them from now on. */
    fun blockContact(fingerprint: ByteArray, deleteHistory: Boolean, now: Long) =
        check(VoidCore.blockContact(handle, fingerprint, deleteHistory, now))

    fun unblockContact(fingerprint: ByteArray) = check(VoidCore.unblockContact(handle, fingerprint))

    fun blockedContacts(): List<BlockedContact> = BlockedContact.parseAll(VoidCore.blockedContacts(handle))

    /** [confirmInvite] for someone already a contact, once the user said to connect again (D-038). */
    fun confirmInviteAgain(fetchId: ByteArray, localName: String, firstMessage: String, now: Long): ByteArray {
        val result = VoidCore.confirmInviteAgain(handle, fetchId, localName, firstMessage, now)
            ?: throw VoidException(VoidStatus.FAILED)
        val status = VoidStatus.from(result.status)
        if (status != VoidStatus.OK) throw VoidException(status)
        return result.fingerprint
    }

    /** Records still to leave this phone for one contact: the handshake, right after connecting. */
    fun pendingRecords(fingerprint: ByteArray): Int = VoidCore.pendingRecords(handle, fingerprint).coerceAtLeast(0)

    /** Whether anything has arrived from this contact on the session the user sends on. */
    fun heardFrom(fingerprint: ByteArray): Boolean = VoidCore.heardFrom(handle, fingerprint) == 1

    // --- groups (D-035) --------------------------------------------------------

    /** The groups this device knows, those the user left included. */
    fun groups(): List<GroupSummary> = GroupSummary.parseAll(VoidCore.groups(handle))

    /** Make a group of the user and [members], all contacts. Returns its id. */
    fun createGroup(name: String, members: List<ByteArray>, now: Long): ByteArray {
        val id = ByteArray(32)
        check(VoidCore.createGroup(handle, name, pack(members), now, id))
        return id
    }

    /** Set who is in a group the user made: everyone but the user. */
    fun setGroupMembers(id: ByteArray, members: List<ByteArray>, now: Long) =
        check(VoidCore.setGroupMembers(handle, id, pack(members), now))

    fun renameGroup(id: ByteArray, name: String, now: Long) = check(VoidCore.renameGroup(handle, id, name, now))

    /** Leave a group; for the user who made it, close it for everyone. */
    fun leaveGroup(id: ByteArray, now: Long) = check(VoidCore.leaveGroup(handle, id, now))

    private fun pack(members: List<ByteArray>): ByteArray {
        val out = ByteArray(members.size * 32)
        members.forEachIndexed { i, fp ->
            require(fp.size == 32)
            fp.copyInto(out, i * 32)
        }
        return out
    }

    // --- history and timers (D-047) ----------------------------------------------

    val retention: RetentionPolicy
        get() = RetentionPolicy.fromCode(VoidCore.retention(handle)) ?: RetentionPolicy.default

    fun setRetention(policy: RetentionPolicy, now: Long) = check(VoidCore.setRetention(handle, policy.code, now))

    // --- receipts (D-051) -------------------------------------------------------------

    fun markRead(fingerprint: ByteArray): Int = VoidCore.markRead(handle, fingerprint)

    val readReceipts: Boolean
        get() = VoidCore.readReceipts(handle)

    fun setReadReceipts(on: Boolean) = check(VoidCore.setReadReceipts(handle, on))

    fun setDisappearingTimer(timer: DisappearingTimer, fingerprint: ByteArray, now: Long) =
        check(VoidCore.setDisappearingTimer(handle, fingerprint, timer.code, now))

    // --- the app PIN and the duress PIN (D-047) --------------------------------

    val pinState: PinState
        get() {
            val bits = VoidCore.pinState(handle)
            return PinState(hasPin = bits and 1 != 0, hasDuressPin = bits and 2 != 0)
        }

    /** About a second of Argon2id: never on the main thread. A null [duress] sets none. */
    fun setPin(pin: String, duress: String?) {
        val unlock = pin.toByteArray(Charsets.UTF_8)
        val duressBytes = duress?.toByteArray(Charsets.UTF_8) ?: ByteArray(0)
        try {
            check(VoidCore.setPin(handle, unlock, duressBytes))
        } finally {
            unlock.fill(0)
            duressBytes.fill(0)
        }
    }

    fun clearPin() = check(VoidCore.clearPin(handle))

    /**
     * Classify a PIN typed at the lock screen. About a second whatever it is,
     * and done outside the engine's lock, so it may run off the engine thread.
     */
    fun checkPin(pin: String): PinCheck {
        val bytes = pin.toByteArray(Charsets.UTF_8)
        val outcome = try {
            PinOutcome.from(VoidCore.checkPin(handle, bytes))
        } finally {
            bytes.fill(0)
        }
        return when (outcome) {
            PinOutcome.UNLOCK -> PinCheck.UNLOCK
            PinOutcome.DURESS -> PinCheck.DURESS
            else -> PinCheck.WRONG
        }
    }

    /** The RAM and store half of duress destruction (FR-STOR-02); the key goes first (D-017). */
    fun duressDestroy() {
        VoidCore.engineDuressDestroy(handle)
    }

    // --- the recovery file (D-047) ---------------------------------------------

    /** A passphrase-sealed recovery file. Argon2id at 256 MiB: a second or two, off the main thread. */
    fun exportRecoveryFile(passphrase: String, includeMessages: Boolean): ByteArray {
        val pass = passphrase.toByteArray(Charsets.UTF_8)
        val status = IntArray(1)
        val archive = try {
            VoidCore.engineExport(handle, pass, includeMessages, status)
        } finally {
            pass.fill(0)
        }
        check(status[0])
        return archive
    }

    // --- profile pictures (D-042) ------------------------------------------------

    /** This user's fingerprint, under which their own picture is kept. */
    val ownFingerprint: ByteArray get() = VoidCore.ownFingerprint(handle)

    /** Make an uploaded attachment the user's picture — or, with null, remove it — and tell every contact. */
    fun setProfilePicture(transfer: AttachmentTransfer?, now: Long) =
        check(VoidCore.setProfilePicture(handle, transfer?.handle ?: 0L, now))

    /** Send the user's picture to one contact just made, who has not had it. */
    fun sendProfilePicture(fingerprint: ByteArray, now: Long) {
        VoidCore.sendProfilePicture(handle, fingerprint, now)
    }

    fun profilePictures(): List<ProfilePicture> = ProfilePicture.parseAll(VoidCore.profilePictures(handle))

    /** Fingerprints whose picture changed since this was last asked. */
    fun takeProfileChanges(): List<ByteArray> {
        val bytes = VoidCore.takeProfileChanges(handle)
        return (0 until bytes.size / 32).map { bytes.copyOfRange(it * 32, it * 32 + 32) }
    }

    /** Remove sealed copies no message points at any more. */
    fun sweepAttachments() {
        VoidCore.sweepAttachments(handle)
    }

    private fun check(status: Int) {
        val s = VoidStatus.from(status)
        if (s != VoidStatus.OK) throw VoidException(s)
    }

    // --- Tor -----------------------------------------------------------------

    /**
     * Opens a circuit to `onionAddress:port` and makes it this engine's
     * transport (FR-TRANS-04's pinning: the onion address *is* the relay's
     * public key, so there is no certificate authority anywhere in this
     * path). Blocks on the network, and does not hold the engine's lock while
     * it connects.
     */
    fun attachTor(tor: TorHandle, onionAddress: String, port: Int) {
        val status = VoidStatus.from(VoidCore.engineAttachTor(handle, tor.handle, onionAddress, port))
        if (status != VoidStatus.OK) throw VoidException(status)
        attachedTor = tor
    }

    // --- calls ---------------------------------------------------------------

    /** What a call needs to open its media connection. Never rendered, never logged. */
    class CallCredentials(
        val callId: ByteArray,
        val mediaSecret: ByteArray,
        val address: String,
        val port: Int,
        /** A video call: fixed by the offer, at both ends. */
        val video: Boolean,
    )

    /**
     * Place a call to a contact whose onion service is already publishing.
     * `now` is in seconds: the offer carries it, so one that reaches the
     * callee too late to be live shows as missed instead of ringing.
     */
    fun placeCall(fingerprint: ByteArray, onionAddress: String, port: Int, video: Boolean, now: Long): CallCredentials {
        val callId = ByteArray(16)
        val secret = ByteArray(32)
        if (!VoidCore.enginePlaceCall(handle, fingerprint, onionAddress, port, video, now, callId, secret)) {
            throw VoidException(VoidStatus.FAILED)
        }
        return CallCredentials(callId, secret, onionAddress, port, video)
    }

    /**
     * Add a contact to the call this engine hosts (D-053), given an onion
     * service published for their leg. Throws `TOO_LARGE` when the call is full.
     */
    fun addToCall(fingerprint: ByteArray, onionAddress: String, port: Int, now: Long): CallCredentials {
        val callId = ByteArray(16)
        val secret = ByteArray(32)
        val code = VoidCore.engineAddToCall(handle, fingerprint, onionAddress, port, now, callId, secret)
        if (code != 0) throw VoidException(VoidStatus.from(code))
        return CallCredentials(callId, secret, onionAddress, port, false)
    }

    /** How many more people the call this engine hosts can take. */
    val callRoom: Int get() = VoidCore.engineCallRoom(handle)

    /** Answer an incoming call, returning what the media connection needs. */
    fun answerCall(fingerprint: ByteArray): CallCredentials {
        val callId = ByteArray(16)
        val secret = ByteArray(32)
        val portAndVideo = IntArray(2)
        val address = VoidCore.engineAnswerCall(handle, fingerprint, callId, secret, portAndVideo)
        if (address.isEmpty()) throw VoidException(VoidStatus.FAILED)
        return CallCredentials(callId, secret, address, portAndVideo[0], portAndVideo[1] == 1)
    }

    // --- attachments (D-032) ---------------------------------------------------

    /**
     * Seal the file at [file] for sending, under a key made for it alone, into
     * the core's own directory. Reads the file once; delete it afterwards. Does
     * not wait on the engine, so it is safe off the engine thread.
     */
    fun prepareAttachment(
        file: File,
        name: String,
        mime: String,
        width: Int,
        height: Int,
        caption: String,
    ): AttachmentTransfer {
        val status = IntArray(1)
        val transfer = VoidCore.enginePrepareAttachment(
            handle, file.absolutePath, name, mime, width, height, caption, status,
        )
        if (transfer == 0L) {
            throw VoidException(VoidStatus.from(status[0]).takeIf { it != VoidStatus.OK } ?: VoidStatus.FAILED)
        }
        return AttachmentTransfer(transfer)
    }

    /** Send an uploaded file: its pointer goes through the ratchet like any message. */
    fun sendAttachment(transfer: AttachmentTransfer, fingerprint: ByteArray, now: Long) {
        val status = VoidStatus.from(VoidCore.engineSendAttachment(handle, fingerprint, transfer.handle, now))
        if (status != VoidStatus.OK) throw VoidException(status)
    }

    /** A handle to a file in the history, to fetch it; null if no message points at it. */
    fun openAttachment(id: ByteArray): AttachmentTransfer? =
        VoidCore.engineAttachmentOpen(handle, id).takeIf { it != 0L }?.let { AttachmentTransfer(it) }

    /** A file this phone holds, opened into memory; null if not here or not intact. */
    fun readAttachment(id: ByteArray): ByteArray? =
        VoidCore.engineAttachmentRead(handle, id).takeIf { it.isNotEmpty() }

    /** Write a file out in the clear, for a viewer or the share sheet. The caller owns it after. */
    fun exportAttachment(id: ByteArray, dest: File) {
        val status = VoidStatus.from(VoidCore.engineAttachmentExport(handle, id, dest.absolutePath))
        if (status != VoidStatus.OK) throw VoidException(status)
    }

    /**
     * The caller saw the callee's first authenticated media frame: the call is
     * answered, without waiting a mailbox delay for the relayed answer.
     */
    fun markCallConnected(fingerprint: ByteArray): Boolean = VoidCore.engineMarkCallConnected(handle, fingerprint)

    /** End a call. Local state clears whether or not the signal gets out. */
    fun endCall(fingerprint: ByteArray, reason: CallEndReason) {
        VoidCore.engineEndCall(handle, fingerprint, reason.code)
    }

    /** Everything that has happened to calls since the last drain. */
    fun takeCallEvents(): List<CallEvent> =
        CallEvent.parseAll(VoidCore.engineTakeCallEvents(handle))

    companion object {
        /** An engine held in memory only, with a fresh identity — for tests. */
        fun inMemory(): Engine {
            val handle = VoidCore.engineNew()
            if (handle == 0L) throw VoidException(VoidStatus.FAILED)
            return Engine(handle)
        }

        /**
         * Open this device's engine: restore it, or create it with a fresh
         * identity on first launch (D-026). [kek] is the key [KeyVault]
         * released; it is zeroed before this returns. Throws
         * [VoidStatus.LOCKED] if it does not open the existing database, and
         * replaces nothing in that case.
         */
        fun open(dataDir: File, kek: ByteArray, backing: VaultBacking, nowMs: Long): Engine {
            val status = IntArray(1)
            val handle = try {
                VoidCore.engineOpen(dataDir.absolutePath, kek, backing.raw, nowMs, status)
            } finally {
                kek.fill(0)
            }
            if (handle == 0L) {
                throw VoidException(VoidStatus.from(status[0]).takeIf { it != VoidStatus.OK } ?: VoidStatus.FAILED)
            }
            return Engine(handle)
        }

        /**
         * Replace this phone's fresh, unused Void with one restored from a
         * recovery file (D-047). The caller must have closed its own engine for
         * [dataDir] first. Throws [VoidStatus.FAILED] if that Void was used, and
         * [VoidStatus.BAD_PASSPHRASE] for a wrong passphrase or a damaged file —
         * which leaves the fresh Void as it was. [kek] is zeroed.
         */
        fun restore(
            dataDir: File,
            kek: ByteArray,
            backing: VaultBacking,
            archive: ByteArray,
            passphrase: String,
            nowMs: Long,
        ): Engine {
            val status = IntArray(1)
            val pass = passphrase.toByteArray(Charsets.UTF_8)
            val handle = try {
                VoidCore.engineImport(dataDir.absolutePath, kek, backing.raw, archive, pass, nowMs, status)
            } finally {
                kek.fill(0)
                pass.fill(0)
            }
            if (handle == 0L) {
                throw VoidException(VoidStatus.from(status[0]).takeIf { it != VoidStatus.OK } ?: VoidStatus.FAILED)
            }
            return Engine(handle)
        }
    }
}

/** Hex rendering of a byte array, for map keys. */
fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

/**
 * An ephemeral onion service published for one outgoing call.
 *
 * Freeing it unpublishes the service and deletes its keys, which is what makes
 * each call's address unlinkable from the last one's.
 */
class CallHost private constructor(private val handle: Long) {
    /** The address to put in the offer. */
    val address: String = VoidCore.callHostAddress(handle)

    private val lock = Any()
    private var accepting = false
    private var releaseRequested = false
    private var freed = false

    /**
     * Block until the callee connects, the answer window closes, or
     * [release]. Call it straight after placing the call — not once the
     * relayed answer arrives: the callee dials the moment they answer, and
     * their first authenticated frame is the answer (D-028). Never on the main
     * thread.
     */
    fun accept(credentials: Engine.CallCredentials): CallMedia? {
        synchronized(lock) {
            if (freed || releaseRequested) return null
            accepting = true
        }
        val media = VoidCore.callHostAccept(handle, credentials.mediaSecret, credentials.callId, credentials.video)
        synchronized(lock) {
            accepting = false
            if (releaseRequested && !freed) {
                freed = true
                VoidCore.callHostFree(handle)
            }
        }
        return if (media != 0L) CallMedia(media, credentials.video) else null
    }

    /**
     * Stop waiting and let the handle go: at once if nothing is using it,
     * otherwise as soon as a blocked [accept] — woken here — returns. Freeing
     * it while [accept] was still on its way into native code would free a
     * handle about to be used. Safe to call more than once.
     */
    fun release() {
        synchronized(lock) {
            if (freed) return
            if (accepting) {
                releaseRequested = true
                VoidCore.callHostCancel(handle)
            } else {
                freed = true
                VoidCore.callHostFree(handle)
            }
        }
    }

    companion object {
        fun publish(tor: TorHandle, keyDir: String): CallHost {
            val handle = VoidCore.callHostPublish(tor.handle, keyDir)
            if (handle == 0L) throw VoidException(VoidStatus.OFFLINE)
            return CallHost(handle)
        }
    }
}

/**
 * One call's live media connection.
 *
 * Used from a sending thread and a receiving thread while the main thread may
 * hang up. The core's handle is safe for that; the rule on this side is only
 * the order of teardown: [close], join the threads that use it, then [free].
 * [CallAudio.stop] does exactly that.
 */
class CallMedia internal constructor(private val handle: Long, val isVideo: Boolean) {
    /** Encrypt and send one encoded frame; empty is silence. False once the connection is gone. */
    fun send(audio: ByteArray): Boolean = VoidCore.callMediaSend(handle, audio)

    /** Receive one frame, waiting up to two seconds. */
    fun receive(): MediaReceive {
        val framed = VoidCore.callMediaRecv(handle)
        if (framed.isEmpty()) return MediaReceive.Closed
        return when (framed[0].toInt()) {
            0 -> MediaReceive.Audio(framed.copyOfRange(1, framed.size))
            1 -> MediaReceive.Silence
            2 -> MediaReceive.Nothing
            else -> MediaReceive.Closed
        }
    }

    /** Wake a blocked [receive] within about a tenth of a second, and refuse later sends. */
    fun close() = VoidCore.callMediaClose(handle)

    /** Release the handle. Only after every thread using it has finished. */
    fun free() = VoidCore.callMediaFree(handle)

    // --- video (D-033) ---

    /** Queue one encoded unit; false if dropped — encode a keyframe next. Never waits on the network. */
    fun pushVideo(unit: VideoUnit): Boolean =
        VoidCore.callVideoPush(handle, unit.data, unit.keyframe, unit.rotation, unit.timestampMs) == 0

    /** The next whole unit the other end sent, if one is waiting. */
    fun takeVideo(): VideoUnit? {
        val framed = VoidCore.callVideoTake(handle)
        if (framed.size < 6) return null
        val timestamp = (framed[2].toInt() and 0xff) or
            ((framed[3].toInt() and 0xff) shl 8) or
            ((framed[4].toInt() and 0xff) shl 16) or
            ((framed[5].toInt() and 0xff) shl 24)
        return VideoUnit(
            data = framed.copyOfRange(6, framed.size),
            keyframe = framed[0].toInt() and 1 != 0,
            rotation = framed[1].toInt() and 3,
            timestampMs = timestamp,
        )
    }

    /** Whether the next encoded frame should be a keyframe. */
    val videoNeedsKeyframe: Boolean get() = VoidCore.callVideoNeedsKeyframe(handle)

    /** Tell the other end the camera is on or off. */
    fun setCamera(on: Boolean) = VoidCore.callVideoSetCamera(handle, on)

    /** Whether the other end says its camera is off. */
    val peerCameraOff: Boolean get() = VoidCore.callVideoPeerCameraOff(handle)

    /** Whether the other end can take a switch to video mid-call (D-041). Unknown — false — until its first frame. */
    val peerCanSwitch: Boolean get() = VoidCore.callMediaPeerCanSwitch(handle)

    /** Start sending video on a voice call (D-041); false if the other end can't take it. There is no way back. */
    fun startSendingVideo(): Boolean = VoidCore.callVideoStartSending(handle) == 0

    /** Whether this end's frames are video-call size. */
    val sendsVideo: Boolean get() = VoidCore.callMediaSendsVideo(handle)

    /** Whether the other end's frames are video-call size: its camera may still be off. */
    val receivesVideo: Boolean get() = VoidCore.callMediaReceivesVideo(handle)

    companion object {
        /** Dial the caller's service (the callee side). Blocks. */
        fun connect(tor: TorHandle, credentials: Engine.CallCredentials): CallMedia? {
            val media = VoidCore.callMediaConnect(
                tor.handle,
                credentials.address,
                credentials.port,
                credentials.mediaSecret,
                credentials.callId,
                credentials.video,
            )
            return if (media != 0L) CallMedia(media, credentials.video) else null
        }
    }
}

/**
 * A bootstrapped Arti client (D-009: the async runtime lives here, never in
 * [Engine]'s own dependency graph). [bootstrap] blocks the calling thread
 * until the circuit is up or bootstrap fails — commonly tens of seconds —
 * so call it from a background dispatcher, never from the main thread.
 */
class TorHandle private constructor(internal val handle: Long) {
    fun close() = VoidCore.torFree(handle)

    companion object {
        fun bootstrap(stateDir: String, cacheDir: String): TorHandle {
            val handle = VoidCore.torBootstrap(stateDir, cacheDir)
            if (handle == 0L) throw VoidException(VoidStatus.OFFLINE)
            return TorHandle(handle)
        }
    }
}

/** Thrown by [Engine]'s methods on a non-OK [VoidStatus]. */
class VoidException(val status: VoidStatus) : Exception() {
    /** Plain language, per FR-UI-03. No jargon, and no reassurance we cannot back up. */
    override val message: String
        get() = when (status) {
            VoidStatus.OFFLINE ->
                "Void can't reach the network right now. Your message is saved on this " +
                    "device and will send when it can. It has not been sent any other way."
            VoidStatus.KEY_CHANGED ->
                "This contact's security code changed. Messaging is paused until you check " +
                    "with them through another channel."
            VoidStatus.LOCKED -> "Void is locked."
            VoidStatus.EXPIRED -> "This invitation has expired. Ask them for a new one."
            VoidStatus.ALREADY_CONNECTED -> "You're already connected with this person."
            VoidStatus.OWN_INVITE ->
                "That's your own invitation. Send it to the person you want to talk to."
            VoidStatus.WRONG_RELAY ->
                "This invitation uses a different Void server from this app, so it can't be " +
                    "opened here."
            VoidStatus.TOO_LARGE -> {
                val mb = VoidCore.attachmentMaxBytes() / (1024 * 1024)
                "That file is too big to send. Void sends files up to $mb MB."
            }
            VoidStatus.CANCELLED -> "Cancelled."
            VoidStatus.NOT_IN_GROUP ->
                "You're no longer in this group, or only the person who made it can do that."
            VoidStatus.BLOCKED -> "You blocked this person. Unblock them in Security first."
            VoidStatus.BAD_PASSPHRASE ->
                "That passphrase doesn't open this file, or the file is damaged."
            else -> "Something went wrong. Nothing was sent."
        }
}

/** One encoded video frame, as it crosses the core. H.264 Annex B by agreement between the apps. */
class VideoUnit(val data: ByteArray, val keyframe: Boolean, val rotation: Int, val timestampMs: Int)

/**
 * One file being sent or fetched. Frees its handle exactly once.
 *
 * Upload and download block for the whole transfer, so they run on a thread of
 * their own; [progress] can be read from any thread meanwhile.
 */
class AttachmentTransfer internal constructor(internal val handle: Long) {
    /** Its relay address. */
    val id: ByteArray = VoidCore.attachmentId(handle)

    private val lock = Any()
    private var freed = false

    /** How far along, from 0 to 1. */
    val fraction: Float
        get() {
            val packed = VoidCore.attachmentProgress(handle)
            val done = (packed ushr 32).toInt()
            val total = (packed and 0xffffffffL).toInt()
            return if (total == 0) 0f else done.toFloat() / total
        }

    fun cancel() = VoidCore.attachmentCancel(handle)

    /** Park the sealed file on the relay. Blocks; safe to run again after a failure. */
    fun upload(tor: TorHandle) {
        val status = VoidStatus.from(
            VoidCore.attachmentUpload(tor.handle, RelayConfig.ONION_ADDRESS, RelayConfig.PORT, handle),
        )
        if (status != VoidStatus.OK) throw VoidException(status)
    }

    /** Fetch a received file from the relay, every chunk checked, then let the relay forget it. Blocks. */
    fun download(tor: TorHandle) {
        val status = VoidStatus.from(
            VoidCore.attachmentDownload(tor.handle, RelayConfig.ONION_ADDRESS, RelayConfig.PORT, handle),
        )
        if (status != VoidStatus.OK) throw VoidException(status)
    }

    /** Release the handle; its key is wiped once nothing is using it. Safe twice. */
    fun free() {
        synchronized(lock) {
            if (freed) return
            freed = true
        }
        VoidCore.attachmentFree(handle)
    }
}
