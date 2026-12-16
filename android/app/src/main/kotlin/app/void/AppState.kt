package app.void

import android.content.Context
import android.os.SystemClock
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.asImageBitmap
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import kotlin.math.max
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Bootstrap progress for the Tor circuit. */
enum class TorStatus { NOT_STARTED, BOOTSTRAPPING, CONNECTED, FAILED }

/** Which tab is showing — so a notification can bring the chats forward. */
enum class MainTab { CHATS, SECURITY }

/**
 * The Tor client, shared by every engine this process opens. Arti holds a
 * lock on its state directory, so a second client in the same process —
 * after a restore, or the duress PIN — would fail to start; this one is kept.
 */
class TorBox {
    @Volatile var handle: TorHandle? = null
        private set

    /** The client, bootstrapping it the first time. Blocks; never on the main thread. */
    @Synchronized
    fun bootstrap(context: Context): TorHandle {
        handle?.let { return it }
        val state = File(context.noBackupFilesDir, "tor-state").apply { mkdirs() }
        val cache = File(context.cacheDir, "tor-cache").apply { mkdirs() }
        // Owner-only: Arti refuses a state or cache directory anyone else can read.
        for (dir in listOf(state, cache)) {
            dir.setReadable(false, false)
            dir.setReadable(true, true)
            dir.setExecutable(false, false)
            dir.setExecutable(true, true)
        }
        return TorHandle.bootstrap(state.absolutePath, cache.absolutePath).also { handle = it }
    }
}

/** An invitation made on this device, as the "show my code" screen needs it. */
data class ShownInvite(
    val id: ByteArray,
    val link: String,
    val contactLabel: String,
    /** Records still being parked on the relay: 0 means it can be collected now. Null until known. */
    val uploadRemaining: Int? = null,
    /** Set once someone accepts it, to the name they now have here. */
    val joinedName: String? = null,
    /** And who they are. */
    val joinedFingerprint: ByteArray? = null,
    val expired: Boolean = false,
)

/** An invitation the user opened, while it is collected and confirmed. */
data class OpenedInvite(
    val fetchId: ByteArray,
    val stage: Stage,
    /** When it was opened, so the screen can say more the longer it waits. */
    val openedAtMs: Long = System.currentTimeMillis(),
) {
    sealed class Stage {
        data object Fetching : Stage()
        class Ready(val inviterName: String, val fingerprint: ByteArray) : Stage()

        /**
         * From someone the user is already connected with and has heard from.
         * Connecting again is offered, not done: it is only needed when the
         * other person does not see them.
         */
        class AlreadyConnected(val name: String, val fingerprint: ByteArray) : Stage()
        class Failed(val message: String) : Stage()
    }
}

/**
 * After "Connect": the handshake leaving this phone, then the other side
 * confirming they have it (D-038). Shown until then, so nobody puts their
 * phone away halfway and the other person never sees them join.
 */
data class ConnectingContact(
    val fingerprint: ByteArray,
    val name: String,
    /** Records still to leave this phone. Null until the first tick reports. */
    val remaining: Int? = null,
    /** The most there were, for the progress bar. */
    val total: Int = 1,
    /** They have the session: connected both ways. */
    val confirmed: Boolean = false,
)

/** A file moving to or from the relay. */
data class TransferProgress(
    val upload: Boolean,
    /** From 0 to 1. Sealing the file counts as zero. */
    val fraction: Float,
    /** Why it stopped, in plain language, if it failed. */
    val failure: String? = null,
)

/** One message in a conversation, as the screen renders it. */
data class MessageItem(
    /** Stable for the message's life: the engine's record id, or a placeholder's for a file still uploading. */
    val id: String,
    val text: String,
    val isMine: Boolean,
    val delivery: DeliveryState,
    val timestampSeconds: Long,
    /** The file it carries, if any. */
    val attachment: AttachmentInfo? = null,
    /** A transfer in progress for that file, or one that failed. */
    val transfer: TransferProgress? = null,
    /** In a group, who wrote it (for someone else's message). */
    val author: MessageAuthor? = null,
    /** A line about a group itself, shown centred rather than as a bubble. */
    val isNotice: Boolean = false,
) {
    /** What the conversation list shows for this message. */
    val preview: String
        get() {
            val body = bodyPreview
            val who = author ?: return body
            return if (isMine) body else "${who.name}: $body"
        }

    private val bodyPreview: String
        get() {
            val file = attachment ?: return text
            val what = when {
                file.isImage -> "Photo"
                file.isVideo -> "Video"
                file.isAudio -> "Voice message"
                else -> file.name
            }
            return if (text.isEmpty()) what else "$what · $text"
        }
}

/** One row of the conversation list: a contact, or a group. */
data class ConversationSummary(
    /** The contact's fingerprint, or the group's id. */
    val id: ByteArray,
    val name: String,
    val trust: TrustState,
    val lastMessage: String,
    val unread: Int,
    /** When the last message was sent or received, in seconds, for sorting and the row. */
    val lastActivity: Long?,
    /** Set for a group conversation (D-035). */
    val group: GroupSummary? = null,
    /** The disappearing-message timer, for a one-to-one conversation (D-047). */
    val timer: DisappearingTimer = DisappearingTimer.OFF,
    /**
     * A contact restored from a recovery file who has not reconnected yet:
     * nothing can be sent until one of you shares a new invitation (D-047).
     */
    val needsReconnecting: Boolean = false,
) {
    val key: String get() = id.toHex()
    val isGroup: Boolean get() = group != null

    /** Whether the composer is open: the contact's code has not changed, or the user is still in the group. */
    val canSend: Boolean get() = group?.isActive ?: (trust.canSend && !needsReconnecting)

    val displayName: String get() = name.ifBlank { "Unnamed contact" }
}

/**
 * The first `void://` link in [text], or null. A whole pasted message is
 * fine: messaging apps wrap a link in words, quotes or brackets, and may not
 * make a `void://` link tappable at all.
 */
fun findVoidLink(text: String): String? {
    val start = text.indexOf("void://", ignoreCase = true)
    if (start < 0) return null
    var end = start
    while (end < text.length && !text[end].isWhitespace() && text[end] !in "<>\"'") end++
    return text.substring(start, end).trimEnd('.', ',', ';', ':', '!', '?', ')').ifEmpty { null }
}

/** The bytes a hex key stands for. */
fun String.fromHex(): ByteArray = ByteArray(length / 2) { i -> substring(i * 2, i * 2 + 2).toInt(16).toByte() }

/**
 * The one place [Engine] meets Compose state — the Kotlin mirror of
 * `ios/Void/AppState.swift`. Every screen reads from or writes through here;
 * nothing above reimplements protocol logic.
 *
 * Owned by [VoidApplication], not an activity, so rotating the screen leaves
 * the engine running.
 *
 * ## The engine is the source of truth
 *
 * Contacts, groups, their names and trust, and every message's history and
 * delivery state come from the engine's encrypted database (D-026). What is
 * published here is a copy, refreshed after each tick that changed something.
 *
 * ## Threads
 *
 * Every engine call runs on [engineDispatcher], one thread: a tick holds the
 * engine's lock while it waits on the network, so a call from the main thread
 * could freeze the app into "not responding". Compose state is written on the
 * main thread. Tor bootstrap, the relay circuit, call media and file transfers
 * run on their own threads, because none of them needs the engine's lock
 * while it waits.
 *
 * ## Locking (D-047)
 *
 * Void locks again after the time away the user chose ([RelockAfter]), asking
 * for the phone's own screen lock — or, with a PIN set, the PIN — and at
 * launch too. The duress PIN is typed into the same box: [KeyVault.destroy],
 * then [Engine.duressDestroy], then an empty Void (D-017).
 */
class AppState(
    private val context: Context,
    private val engine: Engine,
    val backing: VaultBacking,
    val fingerprintWords: String,
    private val scope: CoroutineScope,
    private val engineDispatcher: CoroutineDispatcher,
    private val torBox: TorBox,
    val prefs: VoidPrefs,
    /** Ask for the PIN or the phone's own lock before showing anything: Void has just started. */
    private val lockAtLaunch: Boolean = false,
) {
    var conversations by mutableStateOf<List<ConversationSummary>>(emptyList())
        private set
    var groups by mutableStateOf<List<GroupSummary>>(emptyList())
        private set
    var messagesByKey by mutableStateOf<Map<String, List<MessageItem>>>(emptyMap())
        private set
    var isOffline by mutableStateOf(true)
        private set
    var torStatus by mutableStateOf(TorStatus.NOT_STARTED)
        private set
    var protectionAcknowledged by mutableStateOf(false)
        private set
    var lastError by mutableStateOf<String?>(null)

    /** A short-lived line at the top of the screen: an invitation accepted, a call ended or missed. */
    var notice by mutableStateOf<String?>(null)
        private set

    /** Whether the add-contact screen is up. */
    var showingNewContact by mutableStateOf(false)

    /** The invitation the "show my code" screen is showing, if any. */
    var shownInvite by mutableStateOf<ShownInvite?>(null)
        private set

    /** The name put on invitations this user makes. Stored encrypted by the engine. */
    var inviteName by mutableStateOf("")

    /** The invitation the user is opening, if any. */
    var openedInvite by mutableStateOf<OpenedInvite?>(null)
        private set

    /** A connection the user just confirmed, while it finishes. */
    var connecting by mutableStateOf<ConnectingContact?>(null)
        private set

    /** The conversation open in the Chats tab, by key. */
    var openChat by mutableStateOf<String?>(null)
        private set

    var selectedTab by mutableStateOf(MainTab.CHATS)

    /** Whether the engine's stored state has been read, so the screens know what they show is real. */
    var loaded by mutableStateOf(false)
        private set

    // --- calls ---------------------------------------------------------------------

    /** The call in progress, if any. At most one: the engine answers a second offer "busy". */
    var activeCall by mutableStateOf<CallSession?>(null)
        private set

    /** A call waiting on the user reading the disclosure. */
    var pendingDisclosure by mutableStateOf<PendingCall?>(null)
        private set

    /** A call's pictures, once either end has video. */
    var callVideo by mutableStateOf<CallVideo?>(null)
        private set

    /** What the other end's video is doing. */
    var remoteVideo by mutableStateOf(RemoteVideoState())
        private set

    /** Quarter turns the other end's picture asks for. */
    var remoteRotation by mutableStateOf(0)
        private set

    /** Whether this end's camera is on. */
    var isCameraOn by mutableStateOf(false)
        private set

    var isFrontCamera by mutableStateOf(true)
        private set

    /** This end's stream is video-sized: a video call, or a voice call whose camera was turned on (D-041). */
    var sendingVideo by mutableStateOf(false)
        private set

    /** The other end's stream is video-sized. */
    var receivingVideo by mutableStateOf(false)
        private set

    /** Whether the camera button can be offered: a video call, or a voice call whose other end can switch. */
    var canTurnOnVideo by mutableStateOf(false)
        private set

    /** The call screen is tucked away so the rest of the app can be used; a bar at the top brings it back. */
    var isCallMinimized by mutableStateOf(false)

    /** The user tapped the camera on a voice call: say what it costs first. */
    var askingToTurnOnVideo by mutableStateOf(false)

    /**
     * Whether the microphone is muted.
     *
     * Muting stops the microphone, not the emission: silence frames go out on
     * the same cadence, so a muted call and a talking one are the same shape
     * on the wire.
     */
    var isMuted by mutableStateOf(false)
        private set

    /** Whether the call plays through the loudspeaker. */
    var isSpeaker by mutableStateOf(false)
        @JvmName("assignSpeaker") private set

    /** Bumped every second during a call so its details re-read the counts. */
    var statsTick by mutableStateOf(0)
        private set

    // --- profile pictures, files, settings --------------------------------------------

    /** This user's fingerprint, under which their own profile picture is kept. */
    var ownFingerprint by mutableStateOf(ByteArray(0))
        private set

    /** The user's own picture is being sealed and uploaded (D-042). */
    var updatingProfilePicture by mutableStateOf(false)
        private set

    /** Files still being sealed or uploaded, by conversation — not in the history until their pointer is sent. */
    var pendingUploads by mutableStateOf<Map<String, List<MessageItem>>>(emptyMap())
        private set

    /** Downloads in progress or failed, by attachment id. */
    var downloads by mutableStateOf<Map<String, TransferProgress>>(emptyMap())
        private set

    var blockedContacts by mutableStateOf<List<BlockedContact>>(emptyList())
        private set

    var retention by mutableStateOf(RetentionPolicy.THIRTY_DAYS)
        @JvmName("assignRetention") private set

    /** Whether the lock screen covers everything. */
    var isLocked by mutableStateOf(false)
        private set

    /** Whether read receipts go out and come in (D-051). */
    var readReceipts by mutableStateOf(true)
        @JvmName("assignReadReceipts") private set

    var pinState by mutableStateOf(PinState(hasPin = false, hasDuressPin = false))
        private set

    /** What the app does after the duress PIN: start again, empty. */
    var onDuress: (() -> Unit)? = null

    /** Restores a recovery file over this fresh Void. Returns why it failed, or null. */
    var onRestore: (suspend (ByteArray, String) -> String?)? = null

    private var contactList: List<Engine.ContactSummary> = emptyList()

    /**
     * Contacts the user found did not match when comparing codes. The engine
     * has no state for a user's verdict — its key-changed state is for a key it
     * saw rotate — so messaging to them is paused here, for this session.
     */
    private val mismatched = mutableSetOf<String>()

    /** The conversation on screen, whose new messages are read as they arrive. */
    private var visibleConversation: String? = null

    private var tickJob: Job? = null
    private var attaching = false
    private var reconnectPending = false
    private var reconnectDelayMs = 5_000L
    private var reconnectJob: Job? = null
    private var callHost: CallHost? = null

    /** How many more people the call this end hosts can take (D-053). */
    var callRoom by mutableIntStateOf(0)
        private set

    /** The adding-someone sheet on the call screen. */
    var showingAddToCall by mutableStateOf(false)

    /** Host: everyone added beyond the first person, by fingerprint hex. */
    private val extraLegs = mutableMapOf<String, ExtraLeg>()

    private class ExtraLeg(val fingerprint: ByteArray) {
        var callId = ByteArray(0)
        var host: CallHost? = null
        var media: CallMedia? = null
        var audioLeg: Int? = null
    }
    private var callAudio: CallAudio? = null
    private var callMedia: CallMedia? = null

    /** Where the receiving thread finds the call's pictures, which a voice call gets only once a camera is on. */
    @Volatile private var videoSlot: CallVideo? = null
    private var noticeJob: Job? = null
    private var statsJob: Job? = null
    private var progressJob: Job? = null
    private var cameraAllowed = false
    private val ringer = Ringer(context)

    /** Uploads in flight, by placeholder id. */
    private val uploads = mutableMapOf<String, UploadJob>()

    /** Downloads in flight, by attachment id. */
    private val downloadHandles = mutableMapOf<String, AttachmentTransfer>()

    /** Picture fetches in flight, by attachment id. */
    private val profileFetches = mutableSetOf<String>()

    private class UploadJob(val key: String, val placeholderId: String) {
        var transfer: AttachmentTransfer? = null
    }

    /** Invitations whose upload progress the tick reports, read on the engine thread. */
    private val watchedInvites = ConcurrentHashMap<String, ByteArray>()

    /** The contact whose handshake progress the tick should report. */
    @Volatile private var watchedConnection: ByteArray? = null

    /** When the tick last reloaded conversations after a deposit, and whether one is owed. Engine thread only. */
    private var sentPending = false
    private var sentLast = 0L

    /** Whether Void is on screen. */
    var inForeground = false
        private set

    /** When the app last left the foreground, if it has not come back since. */
    private var backgroundedAt: Long? = null

    /** The user is about to see a system screen — a picker, the camera, the share sheet, the phone's own lock. */
    private var expectingSystemUi = false
    private var leftForSystemUi = false

    /** Files written out in the clear to be viewed or shared, removed once the user is back. */
    private val viewedFiles = mutableListOf<File>()

    /** Set once this state is being replaced: nothing it started may change anything after. */
    private var stopped = false

    init {
        TempFiles.removeAll(context)
        scope.launch { loadStoredState() }
        connectTor()
        startTicking()
    }

    private suspend fun <T> onEngine(block: (Engine) -> T): T = withContext(engineDispatcher) { block(engine) }

    private class Stored(
        val contacts: List<Engine.ContactSummary>,
        val groups: List<GroupSummary>,
        val histories: Map<String, List<StoredMessage>>,
        val acknowledged: Boolean,
        val inviteName: String,
        val retention: RetentionPolicy,
        val pinState: PinState,
        val blocked: List<BlockedContact>,
        val readReceipts: Boolean,
    )

    private suspend fun loadStoredState() {
        val stored = onEngine { e ->
            val contacts = e.contacts()
            val groups = e.groups()
            val histories = mutableMapOf<String, List<StoredMessage>>()
            for (contact in contacts) histories[contact.key] = e.messages(contact.fingerprint)
            for (group in groups) histories[group.key] = e.messages(group.id)
            Stored(contacts, groups, histories, e.protectionAcknowledged, e.inviteName, e.retention, e.pinState, e.blockedContacts(), e.readReceipts)
        }
        groups = stored.groups
        applyContacts(stored.contacts)
        for ((key, history) in stored.histories) applyHistory(key, history)
        if (stored.acknowledged) protectionAcknowledged = true
        inviteName = stored.inviteName
        retention = stored.retention
        readReceipts = stored.readReceipts
        pinState = stored.pinState
        blockedContacts = stored.blocked
        loadProfilePictures()
        // Asked for at launch too, as iOS asks for Face ID to release the
        // key: the PIN if there is one, otherwise the phone's own lock.
        if (lockAtLaunch && protectionAcknowledged && (pinState.hasPin || deviceCanAuthenticate(context))) {
            isLocked = true
        }
        loaded = true
    }

    fun finishOnboarding() {
        protectionAcknowledged = true
        scope.launch { runCatching { onEngine { it.acknowledgeProtection() } } }
    }

    fun conversation(key: String): ConversationSummary? = conversations.firstOrNull { it.key == key }

    fun name(key: String): String = conversation(key)?.displayName ?: "Unnamed contact"

    // --- ticking (FR-MSG-06) ------------------------------------------------------

    private class TickUpdate(
        val outcome: Engine.TickResult,
        val contactEvents: List<ContactEvent>,
        val callEvents: List<CallEvent>,
        val contacts: List<Engine.ContactSummary>?,
        val groups: List<GroupSummary>?,
        val histories: Map<String, List<StoredMessage>>,
        val inviteUploads: Map<String, Int?>,
        val connection: Triple<ByteArray, Int, Boolean>?,
        val readyHeard: Map<String, Boolean>,
        val profileChanges: List<ByteArray>,
    )

    /**
     * Four times a slot (D-040: a slot is a second), on the engine thread, so
     * a slot is taken within a quarter of a second of falling due rather than
     * up to a whole slot late. The engine decides what each slot carries;
     * ticking more often never sends more. Invitations are collected inside
     * the scheduler's own retrieval slots (D-025).
     */
    private fun startTicking() {
        tickJob?.cancel()
        tickJob = scope.launch(engineDispatcher) {
            while (isActive) {
                val update = runCatching { runTick() }.getOrNull()
                if (update != null && !stopped) withContext(Dispatchers.Main) { apply(update) }
                delay(250)
            }
        }
    }

    /** On the engine thread. Null when nothing happened, so the screens are not woken four times a second. */
    private fun runTick(): TickUpdate? {
        val outcome = engine.tick(System.currentTimeMillis())
        val contactEvents = engine.takeContactEvents()
        val callEvents = engine.takeCallEvents()
        val profileChanges = engine.takeProfileChanges()

        val changed = mutableMapOf<String, ByteArray>()
        var groups: List<GroupSummary>? = null
        when (outcome) {
            is Engine.TickResult.Retrieved -> {
                outcome.messages.forEach { (fp, _) -> changed[fp.toHex()] = fp }
                // A group may have been made, renamed, or changed members.
                groups = engine.groups()
            }
            // A message may just have moved to "Sent": reload, at most every second and a half.
            Engine.TickResult.Deposited, Engine.TickResult.Refused -> sentPending = true
            else -> {}
        }
        val now = SystemClock.elapsedRealtime()
        if (sentPending && now - sentLast >= 1_500) {
            sentPending = false
            sentLast = now
            engine.contacts().forEach { changed[it.key] = it.fingerprint }
            engine.groups().forEach { changed[it.key] = it.id }
        }
        var contacts: List<Engine.ContactSummary>? = null
        if (contactEvents.isNotEmpty()) {
            contacts = engine.contacts()
            for (event in contactEvents) {
                if (event is ContactEvent.Added) changed[event.fingerprint.toHex()] = event.fingerprint
            }
        }
        val histories = changed.mapValues { (_, id) -> engine.messages(id) }
        val inviteUploads = watchedInvites.mapValues { (_, id) -> engine.inviteUploadRemaining(id) }
        val connection = watchedConnection?.let { fp -> Triple(fp, engine.pendingRecords(fp), engine.heardFrom(fp)) }
        // An invitation from someone the user already hears from is shown as
        // "already connected", not as a fresh one to accept.
        val readyHeard = contactEvents.filterIsInstance<ContactEvent.InviteReady>()
            .associate { it.fingerprint.toHex() to engine.heardFrom(it.fingerprint) }
        if (outcome == Engine.TickResult.Waiting && contactEvents.isEmpty() && callEvents.isEmpty() &&
            changed.isEmpty() && inviteUploads.isEmpty() && connection == null && profileChanges.isEmpty()
        ) {
            return null
        }
        return TickUpdate(
            outcome, contactEvents, callEvents, contacts, groups, histories, inviteUploads, connection, readyHeard,
            profileChanges,
        )
    }

    private fun apply(update: TickUpdate) {
        val offline = update.outcome == Engine.TickResult.Offline
        if (offline != isOffline) isOffline = offline
        if (isOffline) scheduleReconnect() else reconnectDelayMs = 5_000
        update.groups?.let { fresh ->
            if (fresh != groups) {
                groups = fresh
                rebuildConversations()
            }
        }
        for ((key, history) in update.histories) applyHistory(key, history)
        update.contacts?.let { applyContacts(it) }
        (update.outcome as? Engine.TickResult.Retrieved)?.let { retrieved ->
            val arrived = retrieved.messages.groupingBy { it.first.toHex() }.eachCount()
            conversations = conversations.map { c ->
                val count = arrived[c.key] ?: 0
                if (count > 0 && c.key != visibleConversation) c.copy(unread = c.unread + count) else c
            }
            sortConversations()
            for ((fp, text) in retrieved.messages) announce(fp.toHex(), text)
            if (visibleConversation in arrived) markVisibleConversationRead()
        }
        if (update.profileChanges.isNotEmpty()) loadProfilePictures()
        shownInvite?.let { shown ->
            val key = shown.id.toHex()
            if (update.inviteUploads.containsKey(key)) shownInvite = shown.copy(uploadRemaining = update.inviteUploads[key])
        }
        update.connection?.let { (fp, remaining, heard) ->
            val current = connecting
            if (current != null && current.fingerprint.contentEquals(fp)) {
                connecting = current.copy(remaining = remaining, total = max(current.total, remaining))
                if (heard) confirmConnection(fp)
            }
        }
        update.contactEvents.forEach { handle(it, update.readyHeard) }
        update.callEvents.forEach { handle(it) }
    }

    private fun applyContacts(contacts: List<Engine.ContactSummary>) {
        contactList = contacts
        rebuildConversations()
    }

    /** The conversation list: every contact, then every group, most recent first. */
    private fun rebuildConversations() {
        val existing = conversations.associateBy { it.key }
        val people = contactList.map { contact ->
            val key = contact.key
            val last = messagesByKey[key]?.lastOrNull()
            ConversationSummary(
                id = contact.fingerprint,
                name = contact.name,
                trust = if (key in mismatched) TrustState.KEY_CHANGED else contact.trust,
                lastMessage = last?.preview ?: existing[key]?.lastMessage.orEmpty(),
                unread = existing[key]?.unread ?: 0,
                lastActivity = last?.timestampSeconds ?: existing[key]?.lastActivity,
                timer = contact.timer,
                needsReconnecting = contact.needsReconnecting,
            )
        }
        val rooms = groups.map { group ->
            val key = group.key
            val last = messagesByKey[key]?.lastOrNull()
            ConversationSummary(
                id = group.id,
                name = group.title,
                trust = TrustState.UNVERIFIED,
                lastMessage = last?.preview ?: existing[key]?.lastMessage.orEmpty(),
                unread = existing[key]?.unread ?: 0,
                lastActivity = last?.timestampSeconds ?: existing[key]?.lastActivity,
                group = group,
            )
        }
        conversations = people + rooms
        sortConversations()
    }

    /** Most recent first; conversations with no messages yet, by name, after. */
    private fun sortConversations() {
        conversations = conversations.sortedWith { a, b ->
            val x = a.lastActivity
            val y = b.lastActivity
            when {
                x != null && y != null -> y.compareTo(x)
                x != null -> -1
                y != null -> 1
                else -> a.name.compareTo(b.name, ignoreCase = true)
            }
        }
    }

    private fun applyHistory(key: String, history: List<StoredMessage>) {
        val items = history.map { message ->
            MessageItem(
                id = "m${message.id}",
                text = message.text,
                isMine = message.isOutgoing,
                delivery = message.delivery,
                timestampSeconds = message.timestampSeconds,
                attachment = message.attachment,
                transfer = message.attachment?.let { downloads[it.key] },
                author = message.author,
                isNotice = message.isNotice,
            )
        }
        messagesByKey = messagesByKey + (key to items)
        val last = items.lastOrNull()
        conversations = conversations.map { c ->
            if (c.key != key) {
                c
            } else if (last != null) {
                c.copy(lastMessage = last.preview, lastActivity = last.timestampSeconds)
            } else {
                c.copy(lastMessage = "")
            }
        }
        // Fetch what arrived, if it is small enough to fetch unasked.
        for (item in items) {
            val file = item.attachment ?: continue
            if (!item.isMine && !file.isLocal && file.size <= AUTO_DOWNLOAD_LIMIT && downloads[file.key] == null) {
                download(file, key)
            }
        }
    }

    /** Everything a conversation shows: the history, then any file of ours still on its way. */
    fun items(key: String): List<MessageItem> = messagesByKey[key].orEmpty() + pendingUploads[key].orEmpty()

    private suspend fun refreshContacts() {
        applyContacts(onEngine { it.contacts() })
    }

    fun openConversation(key: String) {
        visibleConversation = key
        conversations = conversations.map { if (it.key == key && it.unread != 0) it.copy(unread = 0) else it }
        selectedTab = MainTab.CHATS
        openChat = key
        markVisibleConversationRead()
    }

    /**
     * The conversation on screen, with Void in front and unlocked, has been
     * read: the engine sends a read receipt if the user allows them (D-051).
     */
    fun markVisibleConversationRead() {
        val key = visibleConversation ?: return
        if (isLocked || !inForeground) return
        scope.launch { onEngine { it.markRead(key.fromHex()) } }
    }

    fun setReadReceipts(on: Boolean) {
        readReceipts = on
        scope.launch {
            try {
                onEngine { it.setReadReceipts(on) }
            } catch (e: VoidException) {
                lastError = e.message
                readReceipts = onEngine { it.readReceipts }
            }
        }
    }

    fun closeConversation() {
        visibleConversation = null
        openChat = null
    }

    /** The user tapped a notification: bring that conversation forward. */
    fun openFromNotification(key: String) {
        if (conversation(key) == null) return
        showingNewContact = false
        isCallMinimized = activeCall != null
        openConversation(key)
    }

    /**
     * A message arrived: say so, unless the user is already looking at it. In
     * the app, a line at the top; outside it, a notification saying as much as
     * the user chose ([NotificationContent]).
     */
    private fun announce(key: String, text: String) {
        val from = name(key)
        if (inForeground) {
            if (key == visibleConversation) return
            val body = if (text.isEmpty()) "Sent you something" else text.take(80)
            showNotice("$from: $body")
        } else {
            Notifier.message(context, prefs.notificationContent, from, key, text)
        }
    }

    private fun showNotice(text: String) {
        notice = text
        noticeJob?.cancel()
        noticeJob = scope.launch {
            delay(5_000)
            notice = null
        }
    }

    fun dismissNotice() {
        notice = null
    }

    // --- Tor and the relay ------------------------------------------------------------

    /** Bootstrap Arti off the main thread, then attach the relay. */
    private fun connectTor() {
        if (torBox.handle != null) {
            attachRelay()
            return
        }
        if (torStatus == TorStatus.BOOTSTRAPPING) return
        torStatus = TorStatus.BOOTSTRAPPING
        scope.launch {
            val result = withContext(Dispatchers.IO) { runCatching { torBox.bootstrap(context) } }
            if (stopped) return@launch
            result.onSuccess {
                torStatus = TorStatus.NOT_STARTED
                attachRelay()
            }.onFailure {
                torStatus = TorStatus.FAILED
                scheduleReconnect()
            }
        }
    }

    /**
     * Open a circuit to the relay and give it to the engine. Not on the engine
     * thread: connecting takes seconds to minutes, and the engine's lock is
     * taken only once the circuit exists.
     */
    private fun attachRelay() {
        val tor = torBox.handle ?: return
        if (attaching || stopped) return
        attaching = true
        torStatus = TorStatus.BOOTSTRAPPING
        scope.launch {
            val attached = withContext(Dispatchers.IO) {
                runCatching { engine.attachTor(tor, RelayConfig.ONION_ADDRESS, RelayConfig.PORT) }.isSuccess
            }
            attaching = false
            if (stopped) return@launch
            if (attached) {
                torStatus = TorStatus.CONNECTED
                reconnectDelayMs = 5_000
            } else {
                torStatus = TorStatus.FAILED
                scheduleReconnect()
            }
        }
    }

    /**
     * Offline with a way back: try again, waiting twice as long each time,
     * from five seconds up to five minutes. Nothing is ever sent any other way
     * meanwhile (FR-TRANS-05); messages wait in the outbox.
     */
    private fun scheduleReconnect() {
        if (reconnectPending || attaching || torStatus == TorStatus.BOOTSTRAPPING || stopped) return
        reconnectPending = true
        val wait = reconnectDelayMs
        reconnectDelayMs = (reconnectDelayMs * 2).coerceAtMost(300_000)
        reconnectJob = scope.launch {
            delay(wait)
            reconnectPending = false
            if (torBox.handle == null) connectTor() else if (isOffline) attachRelay()
        }
    }

    // --- leaving and coming back ---------------------------------------------------------

    /** Before opening a picker, the camera, the share sheet or the phone's own lock: leaving for it is not leaving Void. */
    fun expectSystemUi() {
        expectingSystemUi = true
    }

    /**
     * Back from something that only paused Void, or never left it — a
     * permission dialog, the fingerprint prompt. Without this, the next
     * ordinary trip away would be mistaken for one through a picker, and
     * lock later than the user chose.
     */
    fun systemUiDone() {
        expectingSystemUi = false
    }

    /** The user switched away from Void. */
    fun enteredBackground() {
        inForeground = false
        leftForSystemUi = expectingSystemUi
        expectingSystemUi = false
        backgroundedAt = SystemClock.elapsedRealtime()
    }

    /**
     * Back in the foreground. Lock again if the user was away long enough, and
     * reconnect now rather than waiting out a backoff that may have grown to
     * minutes, on a fresh circuit if the app was gone long enough for the old
     * one to be dead.
     */
    fun becameActive() {
        inForeground = true
        expectingSystemUi = false
        val left = backgroundedAt
        val away = left?.let { (SystemClock.elapsedRealtime() - it) / 1000.0 } ?: 0.0
        if (left != null) {
            // A picker or the camera is part of using Void; only a long
            // absence through one locks it.
            if (!leftForSystemUi || away >= max(prefs.relockAfter.seconds, 300)) relockIfDue(away)
            leftForSystemUi = false
            removeViewedFiles()
        }
        backgroundedAt = null
        markVisibleConversationRead()
        Notifier.clearCall(context)
        // Started from the front, where Android allows it; it then outlasts
        // the activity (D-052).
        if (prefs.stayConnected) StayConnectedService.start(context)
        reconnectDelayMs = 5_000
        reconnectJob?.cancel()
        reconnectJob = null
        reconnectPending = false
        if (torBox.handle == null) {
            if (torStatus != TorStatus.BOOTSTRAPPING) connectTor()
        } else if (isOffline || torStatus == TorStatus.FAILED || away > 20) {
            attachRelay()
        }
    }

    private fun removeViewedFiles() {
        for (file in viewedFiles) TempFiles.remove(file)
        viewedFiles.clear()
    }

    // --- invitations made here (FR-DISC-01) --------------------------------------------

    /**
     * Make an invitation for one person and show its code. [contactLabel] is
     * what they will be called here once they accept; it never leaves this
     * device. Works offline: the invitation waits in the outbox.
     */
    fun createInvite(contactLabel: String) {
        val myLabel = inviteName.trim()
        val label = contactLabel.trim()
        scope.launch {
            try {
                val created = onEngine { e ->
                    if (e.inviteName != myLabel) e.setInviteName(myLabel)
                    e.createInvite(
                        relay = RelayConfig.ADDRESS,
                        myLabel = myLabel,
                        contactLabel = label,
                        now = System.currentTimeMillis() / 1000,
                        ttlSeconds = 24 * 60 * 60,
                    )
                }
                shownInvite?.let { watchedInvites.remove(it.id.toHex()) }
                watchedInvites[created.id.toHex()] = created.id
                shownInvite = ShownInvite(created.id, created.link, label)
            } catch (e: VoidException) {
                lastError = e.message
            }
        }
    }

    /** Stop showing the code. The invitation stays open until it expires. */
    fun dismissShownInvite() {
        shownInvite?.let { watchedInvites.remove(it.id.toHex()) }
        shownInvite = null
    }

    /** Withdraw the shown invitation entirely. */
    fun cancelShownInvite() {
        val id = shownInvite?.id ?: return
        dismissShownInvite()
        scope.launch { onEngine { it.cancelInvite(id) } }
    }

    // --- invitations opened here ------------------------------------------------------

    /** Open a scanned, tapped or pasted link — or a whole pasted message with one in it. */
    fun openInvite(link: String) {
        val trimmed = findVoidLink(link) ?: link.trim()
        if (trimmed.isEmpty()) return
        val previous = openedInvite?.fetchId
        scope.launch {
            try {
                val fetchId = onEngine { it.openInvite(trimmed, System.currentTimeMillis() / 1000) }
                // The same code scanned again is the same fetch, and keeps what
                // it has collected. Only a different one replaces it.
                if (previous != null && !previous.contentEquals(fetchId)) onEngine { it.cancelFetch(previous) }
                // A full link is ready at once, and its event may already be queued.
                if (openedInvite?.fetchId?.contentEquals(fetchId) != true) {
                    openedInvite = OpenedInvite(fetchId, OpenedInvite.Stage.Fetching)
                }
            } catch (e: VoidException) {
                lastError = if (e.status == VoidStatus.BAD_ARGUMENT) "That isn't a Void invitation link." else e.message
            }
        }
    }

    /**
     * Connect using the invitation that arrived. [name] may be empty to keep
     * the one it carried; [firstMessage] may be empty. [again] connects with
     * someone already a contact, after the user said to.
     *
     * The screen stays up afterwards, showing the handshake leave and then the
     * other side confirm: the step most often lost was someone putting their
     * phone away the moment they tapped Connect.
     */
    fun confirmOpenedInvite(name: String, firstMessage: String, again: Boolean = false) {
        val opened = openedInvite ?: return
        val inviterName = when (val stage = opened.stage) {
            is OpenedInvite.Stage.Ready -> stage.inviterName
            is OpenedInvite.Stage.AlreadyConnected -> if (again) stage.name else return
            else -> return
        }
        val localName = name.trim()
        val message = firstMessage.trim()
        scope.launch {
            try {
                val now = System.currentTimeMillis() / 1000
                val result = onEngine { e ->
                    val fp = if (again) {
                        e.confirmInviteAgain(opened.fetchId, localName, message, now)
                    } else {
                        e.confirmInvite(opened.fetchId, localName, message, now)
                    }
                    Triple(fp, e.contacts(), e.messages(fp)) to e.pendingRecords(fp)
                }
                val (fp, contacts, history) = result.first
                val remaining = result.second
                openedInvite = null
                applyContacts(contacts)
                applyHistory(fp.toHex(), history)
                val shown = localName.ifEmpty { inviterName }
                connecting = ConnectingContact(fp, shown.ifEmpty { "them" }, remaining, max(1, remaining))
                watchedConnection = fp
            } catch (e: VoidException) {
                val stage = opened.stage
                if (e.status == VoidStatus.ALREADY_CONNECTED && stage is OpenedInvite.Stage.Ready) {
                    openedInvite = opened.copy(
                        stage = OpenedInvite.Stage.AlreadyConnected(
                            knownName(stage.fingerprint) ?: stage.inviterName,
                            stage.fingerprint,
                        ),
                    )
                } else {
                    openedInvite = null
                    lastError = e.message
                }
            }
        }
    }

    /** The other side has the session: tell the screen, or the user if the screen is gone. */
    private fun confirmConnection(fingerprint: ByteArray) {
        val current = connecting ?: return
        if (!current.fingerprint.contentEquals(fingerprint) || current.confirmed) return
        connecting = current.copy(confirmed = true, remaining = 0)
        watchedConnection = null
        if (!showingNewContact) showNotice("You're connected with ${current.name}.")
    }

    /** The user closed the screen showing the connection finish. */
    fun dismissConnecting() {
        val current = connecting
        // Still collected and confirmed in the background; the notice comes when it is.
        if (current != null && !current.confirmed) return
        connecting = null
        watchedConnection = null
    }

    /** Stop showing a connection that is still finishing, to add someone else. It finishes regardless. */
    fun stopShowingConnection() {
        connecting = null
        watchedConnection = null
    }

    /** Open the conversation with whoever the user just connected with, or was already connected with. */
    fun openConnected(fingerprint: ByteArray) {
        connecting = null
        watchedConnection = null
        openedInvite?.let { opened -> scope.launch { onEngine { it.cancelFetch(opened.fetchId) } } }
        openedInvite = null
        dismissShownInvite()
        showingNewContact = false
        openConversation(fingerprint.toHex())
    }

    /**
     * The add-contact screen was closed. A code being shown stays valid, an
     * invitation being collected keeps being collected — the screen comes back
     * when it is ready — and a connection finishing keeps finishing.
     */
    fun newContactScreenClosed() {
        showingNewContact = false
        dismissShownInvite()
        if (openedInvite?.stage is OpenedInvite.Stage.Failed) cancelOpenedInvite()
        dismissConnecting()
    }

    private fun knownName(fingerprint: ByteArray): String? =
        contactList.firstOrNull { it.fingerprint.contentEquals(fingerprint) }?.name

    fun cancelOpenedInvite() {
        val id = openedInvite?.fetchId ?: return
        openedInvite = null
        scope.launch { onEngine { it.cancelFetch(id) } }
    }

    private fun handle(event: ContactEvent, readyHeard: Map<String, Boolean>) {
        when (event) {
            is ContactEvent.Added -> {
                watchedInvites.remove(event.inviteId.toHex())
                val who = event.name.ifBlank { "Someone" }
                shownInvite?.let {
                    if (it.id.contentEquals(event.inviteId)) {
                        shownInvite = it.copy(joinedName = who, joinedFingerprint = event.fingerprint)
                    }
                }
                showNotice("$who accepted your invitation.")
            }
            is ContactEvent.InviteExpired -> {
                watchedInvites.remove(event.inviteId.toHex())
                shownInvite?.let { if (it.id.contentEquals(event.inviteId)) shownInvite = it.copy(expired = true) }
            }
            is ContactEvent.InviteReady -> {
                val current = openedInvite
                if (current == null || current.fetchId.contentEquals(event.fetchId)) {
                    val stage = if (readyHeard[event.fingerprint.toHex()] == true) {
                        OpenedInvite.Stage.AlreadyConnected(
                            knownName(event.fingerprint) ?: event.inviterName,
                            event.fingerprint,
                        )
                    } else {
                        OpenedInvite.Stage.Ready(event.inviterName, event.fingerprint)
                    }
                    openedInvite = OpenedInvite(event.fetchId, stage)
                    // Collected while the screen was closed: bring it back.
                    if (!showingNewContact) showingNewContact = true
                }
            }
            is ContactEvent.InviteFailed -> {
                val current = openedInvite
                if (current != null && current.fetchId.contentEquals(event.fetchId)) {
                    openedInvite = current.copy(stage = OpenedInvite.Stage.Failed(event.reason.explanation))
                }
            }
            is ContactEvent.Confirmed -> {
                confirmConnection(event.fingerprint)
                // A contact just made has not had this user's picture.
                scope.launch {
                    runCatching { onEngine { it.sendProfilePicture(event.fingerprint, System.currentTimeMillis() / 1000) } }
                }
            }
            is ContactEvent.Changed -> scope.launch {
                refreshContacts()
                reloadHistory(event.fingerprint.toHex())
            }
            ContactEvent.HistoryChanged -> scope.launch { reloadAllHistories() }
        }
    }

    /** Read one conversation's history again from the engine. */
    private suspend fun reloadHistory(key: String) {
        val id = key.fromHex()
        applyHistory(key, onEngine { it.messages(id) })
    }

    /** Read every loaded history again — after messages expired or a history was cleared. */
    private suspend fun reloadAllHistories() {
        val keys = messagesByKey.keys.toList()
        val histories = onEngine { e -> keys.associateWith { e.messages(it.fromHex()) } }
        for ((key, history) in histories) applyHistory(key, history)
    }

    // --- sending ------------------------------------------------------------------------

    fun send(key: String, text: String) {
        val id = key.fromHex()
        // Shown at once as "Waiting to send", then replaced by the stored copy.
        val pending = MessageItem("q${System.nanoTime()}", text, true, DeliveryState.QUEUED, System.currentTimeMillis() / 1000)
        messagesByKey = messagesByKey + (key to (messagesByKey[key].orEmpty() + pending))
        conversations = conversations.map {
            if (it.key == key) it.copy(lastMessage = pending.preview, lastActivity = pending.timestampSeconds) else it
        }
        sortConversations()
        scope.launch {
            try {
                val history = onEngine { e ->
                    e.send(id, text, System.currentTimeMillis() / 1000)
                    e.messages(id)
                }
                applyHistory(key, history)
            } catch (e: VoidException) {
                lastError = e.message
                applyHistory(key, onEngine { it.messages(id) })
            }
        }
    }

    // --- files (D-032) ---------------------------------------------------------------

    /**
     * Seal, upload, then send a file. Shows at once as a placeholder with its
     * progress; becomes an ordinary message once its pointer is queued.
     */
    fun sendFile(outgoing: OutgoingFile, key: String) {
        if (outgoing.file.length() > VoidCore.attachmentMaxBytes()) {
            TempFiles.remove(outgoing.file)
            lastError = VoidException(VoidStatus.TOO_LARGE).message
            return
        }
        val placeholderId = "p${System.nanoTime()}"
        val placeholder = MessageItem(
            id = placeholderId,
            text = outgoing.caption,
            isMine = true,
            delivery = DeliveryState.QUEUED,
            timestampSeconds = System.currentTimeMillis() / 1000,
            attachment = AttachmentInfo(
                ByteArray(0), outgoing.file.length(), outgoing.width, outgoing.height, outgoing.name, outgoing.mime, false,
            ),
            transfer = TransferProgress(upload = true, fraction = 0f),
        )
        pendingUploads = pendingUploads + (key to (pendingUploads[key].orEmpty() + placeholder))
        val job = UploadJob(key, placeholderId)
        uploads[placeholderId] = job
        scope.launch {
            val sealed = withContext(Dispatchers.IO) {
                runCatching {
                    engine.prepareAttachment(
                        outgoing.file, outgoing.name, outgoing.mime, outgoing.width, outgoing.height, outgoing.caption,
                    )
                }.also { TempFiles.remove(outgoing.file) }
            }
            sealed.onSuccess { transfer ->
                job.transfer = transfer
                updatePlaceholder(job) { item -> item.copy(attachment = item.attachment?.copy(id = transfer.id, isLocal = true)) }
                upload(job)
            }.onFailure { failUpload(job, it.message ?: "That file couldn't be read.") }
        }
    }

    private fun upload(job: UploadJob) {
        val transfer = job.transfer ?: return
        val tor = torBox.handle ?: run {
            failUpload(job, "Waiting for the network. Try again once Void is connected.")
            return
        }
        updatePlaceholder(job) { it.copy(transfer = TransferProgress(upload = true, fraction = 0f)) }
        watchProgress()
        scope.launch {
            val uploaded = withContext(Dispatchers.IO) { runCatching { transfer.upload(tor) } }
            if (uploads[job.placeholderId] == null || stopped) return@launch
            uploaded.onFailure {
                failUpload(job, transferFailure(it, upload = true))
                return@launch
            }
            val id = job.key.fromHex()
            try {
                val history = onEngine { e ->
                    e.sendAttachment(transfer, id, System.currentTimeMillis() / 1000)
                    e.messages(id)
                }
                uploads.remove(job.placeholderId)
                transfer.free()
                pendingUploads = pendingUploads + (job.key to pendingUploads[job.key].orEmpty().filter { it.id != job.placeholderId })
                applyHistory(job.key, history)
            } catch (e: VoidException) {
                failUpload(job, e.message)
            }
        }
    }

    private fun failUpload(job: UploadJob, message: String) {
        updatePlaceholder(job) { item ->
            item.copy(transfer = TransferProgress(upload = true, fraction = item.transfer?.fraction ?: 0f, failure = message))
        }
    }

    private fun updatePlaceholder(job: UploadJob, change: (MessageItem) -> MessageItem) {
        val items = pendingUploads[job.key] ?: return
        pendingUploads = pendingUploads + (job.key to items.map { if (it.id == job.placeholderId) change(it) else it })
    }

    /** Try a failed upload again. */
    fun retryUpload(placeholderId: String) {
        val job = uploads[placeholderId] ?: return
        if (job.transfer == null) discardUpload(placeholderId) else upload(job)
    }

    /** Give up on an upload. Nothing was sent. */
    fun discardUpload(placeholderId: String) {
        val job = uploads.remove(placeholderId) ?: return
        job.transfer?.cancel()
        job.transfer?.free()
        pendingUploads = pendingUploads + (job.key to pendingUploads[job.key].orEmpty().filter { it.id != placeholderId })
    }

    /** Fetch a received file over a circuit of its own. [key] is the conversation it arrived in. */
    fun download(file: AttachmentInfo, key: String) {
        val existing = downloads[file.key]
        if (existing != null && existing.failure == null) return
        val tor = torBox.handle ?: run {
            setDownload(file.key, TransferProgress(upload = false, fraction = 0f, failure = "Waiting for the network."))
            return
        }
        setDownload(file.key, TransferProgress(upload = false, fraction = 0f))
        scope.launch {
            val transfer = onEngine { it.openAttachment(file.id) } ?: run {
                setDownload(file.key, TransferProgress(upload = false, fraction = 0f, failure = "This file is no longer here."))
                return@launch
            }
            downloadHandles[file.key] = transfer
            watchProgress()
            val fetched = withContext(Dispatchers.IO) { runCatching { transfer.download(tor) } }
            downloadHandles.remove(file.key)
            transfer.free()
            if (stopped) return@launch
            fetched.onSuccess {
                downloads = downloads - file.key
                reloadHistory(key)
            }.onFailure {
                setDownload(file.key, TransferProgress(upload = false, fraction = 0f, failure = transferFailure(it, upload = false)))
            }
        }
    }

    private fun setDownload(id: String, progress: TransferProgress?) {
        downloads = if (progress == null) downloads - id else downloads + (id to progress)
        messagesByKey = messagesByKey.mapValues { (_, items) ->
            if (items.none { it.attachment?.key == id }) items else items.map { if (it.attachment?.key == id) it.copy(transfer = progress) else it }
        }
    }

    /** While anything is moving, read its progress four times a second. */
    private fun watchProgress() {
        if (progressJob?.isActive == true) return
        progressJob = scope.launch {
            while (isActive) {
                delay(250)
                var moving = false
                for (job in uploads.values.toList()) {
                    val transfer = job.transfer ?: continue
                    val fraction = transfer.fraction
                    updatePlaceholder(job) { item ->
                        if (item.transfer?.failure == null) {
                            moving = true
                            item.copy(transfer = item.transfer?.copy(fraction = fraction))
                        } else {
                            item
                        }
                    }
                }
                for ((id, transfer) in downloadHandles.toMap()) {
                    moving = true
                    setDownload(id, TransferProgress(upload = false, fraction = transfer.fraction))
                }
                if (!moving) return@launch
            }
        }
    }

    private fun transferFailure(error: Throwable, upload: Boolean): String =
        when ((error as? VoidException)?.status) {
            VoidStatus.OFFLINE -> "Couldn't reach the relay. Try again in a moment."
            VoidStatus.EXPIRED -> "The relay no longer has this file. Ask them to send it again."
            VoidStatus.CANCELLED -> "Cancelled."
            else -> if (upload) "The relay didn't take the file. Try again later." else "This file didn't arrive intact."
        }

    /** The bytes of a file this phone holds — for showing or playing it from memory. Off the engine thread. */
    suspend fun attachmentData(file: AttachmentInfo): ByteArray? =
        withContext(Dispatchers.IO) { runCatching { engine.readAttachment(file.id) }.getOrNull() }

    /**
     * A file written out in the clear for another app to open or share, in
     * the cache; removed once the user is back in Void.
     */
    suspend fun exportAttachment(file: AttachmentInfo): File? {
        val dest = TempFiles.path(context, file.name.ifBlank { "file" })
        val written = withContext(Dispatchers.IO) { runCatching { engine.exportAttachment(file.id, dest) }.isSuccess }
        if (!written) {
            TempFiles.remove(dest)
            return null
        }
        viewedFiles.add(dest)
        return dest
    }

    // --- profile pictures (D-042) --------------------------------------------------------

    /** Show every profile picture this phone knows, fetching any that is not here yet. */
    fun loadProfilePictures() {
        scope.launch {
            val (me, pictures) = onEngine { it.ownFingerprint to it.profilePictures() }
            ownFingerprint = me
            ProfilePictures.keepOnly(pictures.map { it.ownerKey }.toSet())
            for (picture in pictures) {
                if (picture.isLocal) showProfilePicture(picture) else fetchProfilePicture(picture)
            }
        }
    }

    private fun showProfilePicture(picture: ProfilePicture) {
        val owner = picture.ownerKey
        val id = picture.id.toHex()
        if (ProfilePictures.id(owner) == id) return
        scope.launch {
            val image = withContext(Dispatchers.IO) {
                runCatching { engine.readAttachment(picture.id) }.getOrNull()?.let { Images.decode(it, 320)?.asImageBitmap() }
            }
            ProfilePictures.set(owner, image, if (image == null) null else id)
        }
    }

    private fun fetchProfilePicture(picture: ProfilePicture) {
        val tor = torBox.handle ?: return
        val id = picture.id.toHex()
        if (id in profileFetches) return
        profileFetches.add(id)
        scope.launch {
            val transfer = onEngine { it.openAttachment(picture.id) }
            if (transfer == null) {
                profileFetches.remove(id)
                return@launch
            }
            val fetched = withContext(Dispatchers.IO) { runCatching { transfer.download(tor) }.isSuccess }
            transfer.free()
            profileFetches.remove(id)
            if (fetched && !stopped) showProfilePicture(ProfilePicture(picture.owner, picture.id, true))
        }
    }

    /** Make [bytes] this user's picture: square it, seal it, park it on the relay, and send every contact the reference. */
    fun setProfilePicture(bytes: ByteArray) {
        val tor = torBox.handle ?: run {
            lastError = "Void isn't connected yet. Try again once it is."
            return
        }
        updatingProfilePicture = true
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val file = OutgoingMedia.prepareProfilePicture(context, bytes)
                        ?: throw IllegalArgumentException("unreadable")
                    val transfer = try {
                        engine.prepareAttachment(file.file, file.name, file.mime, file.width, file.height, "")
                    } finally {
                        TempFiles.remove(file.file)
                    }
                    try {
                        transfer.upload(tor)
                    } catch (e: Exception) {
                        transfer.free()
                        throw e
                    }
                    transfer
                }
            }
            result.onSuccess { transfer ->
                try {
                    onEngine { it.setProfilePicture(transfer, System.currentTimeMillis() / 1000) }
                } catch (e: VoidException) {
                    lastError = e.message
                } finally {
                    transfer.free()
                }
            }.onFailure {
                lastError = if (it is IllegalArgumentException) "That photo couldn't be used." else transferFailure(it, upload = true)
            }
            updatingProfilePicture = false
            loadProfilePictures()
        }
    }

    /** Stop showing a picture, here and to every contact. */
    fun removeProfilePicture() {
        scope.launch {
            try {
                onEngine { it.setProfilePicture(null, System.currentTimeMillis() / 1000) }
                ProfilePictures.set(ownFingerprint.toHex(), null, null)
            } catch (e: VoidException) {
                lastError = e.message
            }
            loadProfilePictures()
        }
    }

    // --- groups (D-035) -------------------------------------------------------------------

    /** Make a group with [members], all contacts, and open it once it exists. */
    fun createGroup(name: String, members: List<ByteArray>, opened: (String) -> Unit) {
        scope.launch {
            try {
                val (id, fresh, history) = onEngine { e ->
                    val id = e.createGroup(name, members, System.currentTimeMillis() / 1000)
                    Triple(id, e.groups(), e.messages(id))
                }
                groups = fresh
                rebuildConversations()
                applyHistory(id.toHex(), history)
                opened(id.toHex())
            } catch (e: VoidException) {
                lastError = e.message
            }
        }
    }

    /** Set who is in a group the user made: everyone but the user. */
    fun setGroupMembers(id: ByteArray, members: List<ByteArray>) =
        groupChange(id) { it.setGroupMembers(id, members, System.currentTimeMillis() / 1000) }

    fun renameGroup(id: ByteArray, name: String) =
        groupChange(id) { it.renameGroup(id, name.trim(), System.currentTimeMillis() / 1000) }

    /** Leave a group; for the user who made it, close it for everyone. */
    fun leaveGroup(id: ByteArray) = groupChange(id) { it.leaveGroup(id, System.currentTimeMillis() / 1000) }

    private fun groupChange(id: ByteArray, change: (Engine) -> Unit) {
        scope.launch {
            try {
                val (fresh, history) = onEngine { e ->
                    change(e)
                    e.groups() to e.messages(id)
                }
                groups = fresh
                rebuildConversations()
                applyHistory(id.toHex(), history)
            } catch (e: VoidException) {
                lastError = e.message
            }
        }
    }

    // --- contacts ------------------------------------------------------------------------

    /** Change the name this device shows for a contact. Never transmitted. */
    fun renameContact(fingerprint: ByteArray, name: String) {
        scope.launch {
            try {
                applyContacts(onEngine { e -> e.renameContact(fingerprint, name.trim()); e.contacts() })
            } catch (e: VoidException) {
                lastError = e.message
            }
        }
    }

    /** Remove a contact, and with [deleteHistory] everything said with them. They are not told. */
    fun removeContact(fingerprint: ByteArray, deleteHistory: Boolean) =
        manageContact(fingerprint, deleteHistory) { it.removeContact(fingerprint, deleteHistory) }

    /** Remove a contact and refuse any connection from them from now on. */
    fun blockContact(fingerprint: ByteArray, deleteHistory: Boolean) {
        manageContact(fingerprint, deleteHistory) { it.blockContact(fingerprint, deleteHistory, System.currentTimeMillis() / 1000) }
    }

    private fun manageContact(fingerprint: ByteArray, deleteHistory: Boolean, change: (Engine) -> Unit) {
        val key = fingerprint.toHex()
        scope.launch {
            try {
                val (contacts, blocked) = onEngine { e ->
                    change(e)
                    e.contacts() to e.blockedContacts()
                }
                if (deleteHistory) messagesByKey = messagesByKey - key
                if (openChat == key) closeConversation()
                applyContacts(contacts)
                blockedContacts = blocked
                ProfilePictures.set(key, null, null)
            } catch (e: VoidException) {
                lastError = e.message
            }
        }
    }

    fun refreshBlocked() {
        scope.launch { blockedContacts = onEngine { it.blockedContacts() } }
    }

    fun unblock(fingerprint: ByteArray) {
        scope.launch {
            try {
                blockedContacts = onEngine { e ->
                    e.unblockContact(fingerprint)
                    e.blockedContacts()
                }
            } catch (e: VoidException) {
                lastError = e.message
            }
        }
    }

    // --- disappearing messages and history (D-047) ----------------------------------------

    fun setDisappearingTimer(timer: DisappearingTimer, fingerprint: ByteArray) {
        scope.launch {
            try {
                applyContacts(
                    onEngine { e ->
                        e.setDisappearingTimer(timer, fingerprint, System.currentTimeMillis() / 1000)
                        e.contacts()
                    },
                )
                reloadHistory(fingerprint.toHex())
            } catch (e: VoidException) {
                lastError = e.message
            }
        }
    }

    fun setRetention(policy: RetentionPolicy) {
        retention = policy
        scope.launch {
            try {
                onEngine { it.setRetention(policy, System.currentTimeMillis() / 1000) }
                reloadAllHistories()
            } catch (e: VoidException) {
                lastError = e.message
                retention = onEngine { it.retention }
            }
        }
    }

    // --- locking (D-047) ---------------------------------------------------------------------

    private fun relockIfDue(awaySeconds: Double) {
        if (isLocked || !protectionAcknowledged) return
        if (!prefs.relockAfter.locks(awaySeconds)) return
        // The phone's own lock needs a screen lock set; a PIN does not.
        if (pinState.hasPin || deviceCanAuthenticate(context)) isLocked = true
    }

    /** The phone's own lock said yes, for a Void with no PIN. */
    fun unlockedWithDevice() {
        if (!pinState.hasPin) {
            isLocked = false
            markVisibleConversationRead()
        }
    }

    /** The phone no longer has a screen lock to ask for: nothing to unlock with but itself. */
    fun unlockWithoutDeviceLock() {
        if (!pinState.hasPin && !deviceCanAuthenticate(context)) isLocked = false
    }

    /**
     * A PIN typed at the lock screen. True if Void unlocked — or, for the
     * duress PIN, was destroyed and is starting again empty, which looks the
     * same from outside: the lock screen goes away.
     */
    suspend fun enterPin(pin: String): Boolean = when (checkPin(pin)) {
        PinCheck.UNLOCK -> {
            isLocked = false
            markVisibleConversationRead()
            true
        }
        PinCheck.DURESS -> {
            duress()
            true
        }
        PinCheck.WRONG -> false
    }

    /**
     * D-017: the key first — what makes it irreversible — then what the
     * engine holds, then what is left on disk that could say Void was used.
     */
    private suspend fun duress() {
        KeyVault.destroy(context)
        runCatching { onEngine { it.duressDestroy() } }
        shutDown()
        withContext(Dispatchers.IO) { eraseAfterDuress() }
        onDuress?.invoke()
    }

    /**
     * After the duress PIN: the key and the database are already gone; this
     * removes what is left — sealed files whose keys went with the database,
     * and anything opened to view. Tor's state is kept: it says nothing about
     * the user.
     */
    private fun eraseAfterDuress() {
        File(context.noBackupFilesDir, "data").deleteRecursively()
        TempFiles.removeAll(context)
        prefs.clearAfterDuress()
        Notifier.clearAll(context)
    }

    /**
     * Stop ticking and everything in flight, and let what is queued on the
     * engine finish, before this state is replaced. The engine itself is left
     * open: a circuit or a file being sealed may still be using it, and after
     * the duress PIN or a restore it holds nothing worth freeing.
     */
    suspend fun shutDown() {
        stopped = true
        tickJob?.cancel()
        reconnectJob?.cancel()
        progressJob?.cancel()
        noticeJob?.cancel()
        for (job in uploads.values) job.transfer?.cancel()
        for (transfer in downloadHandles.values) transfer.cancel()
        if (activeCall != null) finishCall(null)
        ringer.stop()
        VoicePlayback.stop()
        ProfilePictures.clear()
        Thumbnails.clear()
        VoicePlayback.durations.clear()
        onEngine { }
    }

    // --- the app PIN and the duress PIN (D-047) ---------------------------------------------

    /** Set the PIN, keeping or replacing the duress PIN. Returns whether it worked; the two PINs must differ. */
    suspend fun setPin(pin: String, duress: String?): Boolean {
        val ok = runCatching { onEngine { it.setPin(pin, duress) } }.isSuccess
        pinState = onEngine { it.pinState }
        return ok
    }

    fun clearPin() {
        scope.launch {
            runCatching { onEngine { it.clearPin() } }
            pinState = onEngine { it.pinState }
        }
    }

    /** Check a PIN. Off the engine thread: it takes a second, and messages keep moving meanwhile. */
    suspend fun checkPin(pin: String): PinCheck = withContext(Dispatchers.Default) { engine.checkPin(pin) }

    // --- the recovery file (D-047) ----------------------------------------------------------

    /** Seal a recovery file under [passphrase]. A second or two of Argon2id, off the main thread. */
    suspend fun makeRecoveryFile(passphrase: String, includeMessages: Boolean): ByteArray? =
        try {
            withContext(Dispatchers.Default) { engine.exportRecoveryFile(passphrase, includeMessages) }
        } catch (e: VoidException) {
            lastError = e.message
            null
        }

    /** Restore a recovery file over this fresh Void. Returns why it failed, or null. */
    suspend fun restore(archive: ByteArray, passphrase: String): String? =
        onRestore?.invoke(archive, passphrase) ?: "Void isn't ready yet."

    // --- verification (FR-DISC-04, FR-DISC-05) -------------------------------------------------

    fun handleVerificationResult(fingerprint: ByteArray, matched: Boolean) {
        val key = fingerprint.toHex()
        if (!matched) {
            // See `mismatched`: the pause lasts for this session.
            mismatched.add(key)
            rebuildConversations()
            return
        }
        mismatched.remove(key)
        scope.launch {
            try {
                applyContacts(onEngine { e -> e.markVerified(fingerprint); e.contacts() })
            } catch (e: VoidException) {
                lastError = e.message
            }
        }
    }

    /** The user checked a changed code another way and chose to continue: "not verified", never "verified". */
    fun acknowledgeKeyChange(fingerprint: ByteArray) {
        val key = fingerprint.toHex()
        mismatched.remove(key)
        scope.launch {
            try {
                applyContacts(
                    onEngine { e ->
                        if (e.contacts().firstOrNull { it.key == key }?.trust == TrustState.KEY_CHANGED) {
                            e.acknowledgeKeyChange(fingerprint)
                        }
                        e.contacts()
                    },
                )
            } catch (e: VoidException) {
                lastError = e.message
            }
        }
    }

    // --- calls (D-024, D-028, D-041) --------------------------------------------------------
    //
    // Drained on the same tick as everything else. Polling rather than a
    // callback keeps the JNI boundary one-directional: nothing in Rust ever
    // calls into the JVM.

    /**
     * Ask for the disclosure before a call connects, in either direction.
     *
     * Gating both placing *and* answering is deliberate. The costs the
     * disclosure names land on whoever is on the call, not whoever started it.
     */
    fun requestCall(fingerprint: ByteArray, video: Boolean = false) {
        if (activeCall != null) return
        pendingDisclosure = PendingCall(fingerprint, isAnswering = false, video = video)
    }

    /** Ask for the disclosure before answering. See [requestCall]. */
    fun requestAnswer() {
        ringer.stop()
        Notifier.clearCall(context)
        val call = activeCall ?: return
        if (call.phase != CallPhase.INCOMING) return
        pendingDisclosure = PendingCall(call.fingerprint, isAnswering = true, video = call.video)
    }

    /**
     * The user read the disclosure, chose to go ahead, and the microphone —
     * and for a video call the camera — permission was settled: asked for at
     * that moment, never at launch. A refused camera means the call goes ahead
     * with it off.
     */
    fun confirmDisclosure(microphoneGranted: Boolean, cameraGranted: Boolean = false) {
        val pending = pendingDisclosure ?: return
        pendingDisclosure = null
        if (!microphoneGranted) {
            lastError = "Void needs the microphone for calls. You can allow it in Settings."
            if (pending.isAnswering) hangUp()
            return
        }
        cameraAllowed = cameraGranted
        if (pending.video && !cameraGranted) showNotice("The camera is off. You can allow it in Settings.")
        if (pending.isAnswering) answerCall() else placeCall(pending.fingerprint, pending.video)
    }

    /** Backing out of an incoming call is a decline, not a silent dismissal — the caller is told. */
    fun cancelDisclosure() {
        val pending = pendingDisclosure ?: return
        pendingDisclosure = null
        if (pending.isAnswering) hangUp()
    }

    /**
     * Start an outgoing call: publish a service, offer it, and wait on it.
     * Publishing touches the network, so it runs off the main thread; the
     * offer is queued the instant the address exists.
     */
    private fun placeCall(fingerprint: ByteArray, video: Boolean) {
        if (activeCall != null) return
        val tor = torBox.handle ?: run {
            lastError = "Void isn't connected yet. Calls need the network."
            return
        }
        isCallMinimized = false
        activeCall = CallSession(fingerprint, ByteArray(0), CallRole.CALLER, CallPhase.PUBLISHING, video = video)
        scope.launch {
            val host = withContext(Dispatchers.IO) {
                runCatching { CallHost.publish(tor, File(context.cacheDir, "call-${System.nanoTime()}").absolutePath) }
                    .getOrNull()
            }
            if (activeCall?.fingerprint?.contentEquals(fingerprint) != true || stopped) {
                host?.release()
                return@launch
            }
            if (host == null) {
                endCall(CallEndReason.FAILED, "Couldn't set up a private connection for the call.")
                return@launch
            }
            callHost = host
            try {
                val credentials = onEngine {
                    it.placeCall(fingerprint, host.address, VoidCore.callPort(), video, System.currentTimeMillis() / 1000)
                }
                val call = activeCall
                if (call == null || !call.fingerprint.contentEquals(fingerprint)) {
                    // Hung up while the offer was being queued: withdraw it, or they ring for nobody.
                    onEngine { it.endCall(fingerprint, CallEndReason.HUNG_UP) }
                    return@launch
                }
                activeCall = call.copy(callId = credentials.callId, phase = CallPhase.RINGING)
                waitForCallee(host, credentials, fingerprint)
            } catch (e: VoidException) {
                finishCall("Couldn't call them. ${e.message}")
            }
        }
    }

    /**
     * Accept on our service from the moment the offer is queued, not once the
     * relayed answer arrives (D-028): the callee dials the moment they answer,
     * and their first authenticated frame is the answer.
     */
    private fun waitForCallee(host: CallHost, credentials: Engine.CallCredentials, fingerprint: ByteArray) {
        scope.launch {
            val media = withContext(Dispatchers.IO) { host.accept(credentials) }
            if (activeCall?.callId?.contentEquals(credentials.callId) != true || stopped) {
                media?.let { it.close(); it.free() }
                return@launch
            }
            if (media == null) {
                // Nobody came within the answer window, or the network failed.
                endCall(CallEndReason.FAILED, "The call couldn't connect.")
                return@launch
            }
            activeCall = activeCall?.copy(phase = CallPhase.CONNECTING)
            startAudio(media, fingerprint, credentials.callId, CallRole.CALLER)
        }
    }

    /** The callee side: answer, then dial the caller's service. */
    private fun answerCall() {
        val call = activeCall ?: return
        if (call.phase != CallPhase.INCOMING) return
        val tor = torBox.handle ?: run {
            endCall(CallEndReason.FAILED, "Void isn't connected, so it couldn't answer.")
            return
        }
        Notifier.clearCall(context)
        activeCall = call.copy(phase = CallPhase.CONNECTING)
        scope.launch {
            try {
                val credentials = onEngine { it.answerCall(call.fingerprint) }
                val media = withContext(Dispatchers.IO) { CallMedia.connect(tor, credentials) }
                if (activeCall?.callId?.contentEquals(credentials.callId) != true || stopped) {
                    media?.let { it.close(); it.free() }
                    return@launch
                }
                if (media == null) {
                    endCall(CallEndReason.FAILED, "Couldn't connect to them.")
                    return@launch
                }
                startAudio(media, call.fingerprint, credentials.callId, CallRole.CALLEE)
            } catch (e: VoidException) {
                endCall(CallEndReason.FAILED, "Couldn't answer. ${e.message}")
            }
        }
    }

    private fun startAudio(media: CallMedia, fingerprint: ByteArray, callId: ByteArray, role: CallRole) {
        val audio = CallAudio(context, media)
        audio.onConnected = { scope.launch { mediaConnected(callId, fingerprint, role) } }
        audio.onDropped = { connectionClosed -> scope.launch { mediaDropped(callId, connectionClosed) } }
        // Every call, voice too: a voice call gets pictures the moment either
        // end turns a camera on (D-041).
        audio.afterReceive = { media -> videoSlot?.drainRemote(media) }
        try {
            // A video call is held at arm's length: loudspeaker. A voice call
            // starts at the ear, with a button to change it.
            audio.start(speaker = media.isVideo)
        } catch (e: Exception) {
            audio.stop()
            endCall(CallEndReason.FAILED, "The microphone isn't available.")
            return
        }
        VoicePlayback.stop()
        callAudio = audio
        callMedia = media
        isSpeaker = audio.isSpeaker
        isMuted = false
        sendingVideo = media.isVideo
        receivingVideo = media.isVideo
        canTurnOnVideo = media.isVideo
        if (media.isVideo) {
            val video = ensureVideo(media)
            video.start(cameraAllowed)
            isCameraOn = video.isCameraOn
        }
        watchCallStats()
        // Keeps the microphone working when the screen locks or the user
        // switches apps, as a phone call does.
        CallService.start(context)
    }

    /** The call's pictures, made the first time either end has video. */
    private fun ensureVideo(media: CallMedia): CallVideo {
        callVideo?.let { return it }
        val pictures = CallVideo(context, media)
        pictures.onRemoteState = { remoteVideo = it }
        pictures.onRemoteRotation = { remoteRotation = it }
        remoteVideo = RemoteVideoState()
        remoteRotation = 0
        videoSlot = pictures
        callVideo = pictures
        isFrontCamera = pictures.isFrontCamera
        return pictures
    }

    /** Refresh the call's counts once a second, and notice the other end turning a camera on. */
    private fun watchCallStats() {
        statsJob?.cancel()
        statsJob = scope.launch {
            var ticks = 0
            while (isActive) {
                if (callAudio == null) return@launch
                if (ticks % 2 == 0) statsTick++
                ticks++
                // Host of a group video call: show the one speaking (D-053).
                if (extraLegs.isNotEmpty()) callVideo?.setSpeaker(callAudio?.loudestLeg)
                if (ticks % 4 == 0 && activeCall?.role == CallRole.CALLER) {
                    callRoom = onEngine { it.callRoom }
                }
                callMedia?.let { media ->
                    val can = media.isVideo || media.peerCanSwitch
                    if (can != canTurnOnVideo) canTurnOnVideo = can
                    if (media.receivesVideo && !receivingVideo) remoteTurnedOnVideo(media)
                }
                delay(500)
            }
        }
    }

    /** The other end turned its camera on in a voice call: show its picture. */
    private fun remoteTurnedOnVideo(media: CallMedia) {
        ensureVideo(media).startDecoding()
        receivingVideo = true
        val call = activeCall ?: return
        activeCall = call.copy(video = true)
        showNotice("${name(call.fingerprint.toHex())} turned on their camera.")
    }

    /** What the call has carried, for its details. */
    fun callStats(): Pair<CallAudio.Stats?, CallVideo.Stats?> = callAudio?.stats to callVideo?.stats

    /**
     * Turn the camera on or off. On a voice call whose other end can switch,
     * first say what turning it on costs. The stream stays the same size on
     * the wire either way.
     */
    fun toggleCamera() {
        if (activeCall?.group == true && !sendingVideo) {
            showNotice("Video can't be turned on during a group call.")
            return
        }
        val video = callVideo
        if (sendingVideo && video != null) {
            video.setCamera(!video.isCameraOn)
            isCameraOn = video.isCameraOn
        } else if (canTurnOnVideo) {
            askingToTurnOnVideo = true
        } else {
            showNotice("They need the latest Void to see video on this call.")
        }
    }

    /**
     * Turn the camera on in a voice call, once the user has read what that
     * costs (D-041): from then on this end's stream is video-sized.
     */
    fun turnOnVideo(cameraGranted: Boolean) {
        askingToTurnOnVideo = false
        val media = callMedia ?: return
        if (activeCall?.phase != CallPhase.ACTIVE) return
        if (!cameraGranted) {
            showNotice("Void needs the camera for video. You can allow it in Settings.")
            return
        }
        if (!media.startSendingVideo()) {
            showNotice("They need the latest Void to see video on this call.")
            return
        }
        val video = ensureVideo(media)
        video.start(cameraAllowed = true)
        isCameraOn = video.isCameraOn
        sendingVideo = true
        activeCall = activeCall?.copy(video = true)
        // At arm's length now, as a video call starts.
        if (!isSpeaker) setSpeaker(true)
    }

    /** Switch between the front and back cameras. */
    fun flipCamera() {
        callVideo?.let {
            it.flipCamera()
            isFrontCamera = it.isFrontCamera
        }
    }

    fun mute(muted: Boolean) {
        isMuted = muted
        callAudio?.muted = muted
    }

    fun setSpeaker(on: Boolean) {
        isSpeaker = on
        callAudio?.isSpeaker = on
    }

    /** The first authenticated frame arrived. For the caller that is the answer. */
    private fun mediaConnected(callId: ByteArray, fingerprint: ByteArray, role: CallRole) {
        val call = activeCall ?: return
        if (!call.callId.contentEquals(callId)) return
        activeCall = call.copy(phase = CallPhase.ACTIVE, connectedAtMs = System.currentTimeMillis())
        if (role == CallRole.CALLER) scope.launch { onEngine { it.markCallConnected(fingerprint) } }
    }

    /**
     * The media connection is over. A closed connection is almost always the
     * other end hanging up — theirs reaches the relay seconds later — so it
     * reads as one. A stall is what "dropped" means.
     */
    private fun mediaDropped(callId: ByteArray, connectionClosed: Boolean) {
        if (activeCall?.callId?.contentEquals(callId) != true) return
        if (firstPersonLeft()) return
        if (connectionClosed) {
            endCall(CallEndReason.HUNG_UP, "Call ended.")
        } else {
            endCall(CallEndReason.FAILED, "The connection dropped.")
        }
    }

    private fun handle(event: CallEvent) {
        when (event) {
            is CallEvent.Incoming -> {
                // The engine already answers a second offer "busy"; this is
                // the UI's own guard on the same rule.
                if (activeCall != null) return
                isCallMinimized = false
                activeCall = CallSession(
                    event.fingerprint, event.callId, CallRole.CALLEE, CallPhase.INCOMING,
                    video = event.video, group = event.group,
                )
                ringer.start()
                if (!inForeground) {
                    Notifier.incomingCall(context, prefs.notificationContent, name(event.fingerprint.toHex()), event.fingerprint.toHex(), event.video)
                }
            }
            is CallEvent.Answered -> {
                // Usually the callee's media got here first and the call is
                // already active; the relayed answer then changes nothing.
                val call = activeCall ?: return
                if (call.callId.contentEquals(event.callId) && call.phase == CallPhase.RINGING) {
                    activeCall = call.copy(phase = CallPhase.CONNECTING)
                }
            }
            is CallEvent.Ended -> {
                val key = event.fingerprint.toHex()
                val leg = extraLegs[key]
                if (leg != null && leg.callId.contentEquals(event.callId)) {
                    dropLeg(key, endInEngine = false, notice = "${name(key)} left the call.")
                    return
                }
                if (activeCall?.callId?.contentEquals(event.callId) == true) {
                    if (firstPersonLeft()) return
                    finishCall(event.reason.plainLanguage)
                }
            }
            is CallEvent.Roster -> {
                val call = activeCall ?: return
                if (!call.callId.contentEquals(event.callId)) return
                activeCall = call.copy(
                    group = true,
                    others = event.members.map { (fingerprint, hostName) ->
                        val name = knownName(fingerprint) ?: hostName.ifBlank { "Someone" }
                        CallParticipant(fingerprint.toHex(), name, connected = true)
                    },
                )
            }
            is CallEvent.Missed -> {
                val key = event.fingerprint.toHex()
                showNotice("Missed call from ${name(key)}.")
                if (!inForeground) Notifier.missedCall(context, prefs.notificationContent, name(key), key)
            }
        }
    }

    /** Decline from the incoming-call notification, without opening Void. */
    fun declineIncoming() {
        if (activeCall?.phase == CallPhase.INCOMING) hangUp()
    }

    /**
     * D-052: keep Void running in the background, so messages are notified
     * and calls ring with the phone locked. Costs battery; off stops it.
     */
    fun setStayConnected(on: Boolean) {
        prefs.updateStayConnected(on)
        if (on) StayConnectedService.start(context) else StayConnectedService.stop(context)
    }

    /** Hang up, decline, or cancel — the one button the call screens have. */
    fun hangUp() {
        val call = activeCall ?: return
        val reason = if (call.phase == CallPhase.INCOMING) CallEndReason.DECLINED else CallEndReason.HUNG_UP
        endCall(reason, if (reason == CallEndReason.DECLINED) "Declined." else "Call ended.")
    }

    /** Tell the engine, then tear down. The engine clears its own state whether or not the signal gets out. */
    private fun endCall(reason: CallEndReason, summary: String) {
        val call = activeCall ?: return
        val everyone = listOf(call.fingerprint) + extraLegs.values.map { it.fingerprint }
        scope.launch {
            for (fingerprint in everyone) runCatching { onEngine { it.endCall(fingerprint, reason) } }
        }
        finishCall(summary)
    }

    // --- group calls (D-053) ----------------------------------------------------------

    /**
     * Whether the call screen offers adding someone: this end placed the call,
     * it is connected, and there is room. A voice call that turned video on
     * (D-041) cannot become a group call.
     */
    val canAddToCall: Boolean
        get() {
            val call = activeCall ?: return false
            if (call.role != CallRole.CALLER || call.phase != CallPhase.ACTIVE) return false
            return callRoom > 0 && (call.video || !(sendingVideo || receivingVideo))
        }

    /** Contacts who could be added to the call now. */
    val addableToCall: List<ConversationSummary>
        get() {
            val call = activeCall ?: return emptyList()
            val on = setOf(call.fingerprint.toHex()) + call.others.map { it.key }
            return conversations.filter { !it.isGroup && it.key !in on }
        }

    /** Host: ring someone else into the call, on a leg of its own. */
    fun addToCall(fingerprint: ByteArray) {
        showingAddToCall = false
        val call = activeCall ?: return
        val key = fingerprint.toHex()
        if (!canAddToCall || key in extraLegs || call.fingerprint.contentEquals(fingerprint)) return
        val tor = torBox.handle ?: run {
            lastError = "Void isn't connected yet. Calls need the network."
            return
        }
        activeCall = call.copy(group = true, others = call.others + CallParticipant(key, name(key), connected = false))
        val leg = ExtraLeg(fingerprint)
        extraLegs[key] = leg
        val video = call.video
        scope.launch {
            val host = withContext(Dispatchers.IO) {
                runCatching { CallHost.publish(tor, File(context.cacheDir, "call-${System.nanoTime()}").absolutePath) }
                    .getOrNull()
            }
            if (extraLegs[key] !== leg || stopped) {
                host?.release()
                return@launch
            }
            if (host == null) {
                dropLeg(key, endInEngine = false, notice = "Couldn't set up a connection to add them.")
                return@launch
            }
            leg.host = host
            try {
                val credentials = onEngine {
                    it.addToCall(fingerprint, host.address, VoidCore.callPort(), System.currentTimeMillis() / 1000)
                }
                if (extraLegs[key] !== leg) {
                    runCatching { onEngine { it.endCall(fingerprint, CallEndReason.HUNG_UP) } }
                    return@launch
                }
                leg.callId = credentials.callId
                callRoom = onEngine { it.callRoom }
                val legCredentials = Engine.CallCredentials(
                    credentials.callId, credentials.mediaSecret, credentials.address, credentials.port, video,
                )
                val media = withContext(Dispatchers.IO) { host.accept(legCredentials) }
                legConnected(key, leg, media)
            } catch (e: VoidException) {
                val notice = if (e.status == VoidStatus.TOO_LARGE) "The call is full." else "Couldn't add them."
                dropLeg(key, endInEngine = false, notice = notice)
            }
        }
    }

    /** Host: someone added has dialled in. Their audio joins the mix. */
    private fun legConnected(key: String, leg: ExtraLeg, media: CallMedia?) {
        val audio = callAudio
        if (extraLegs[key] !== leg || audio == null || stopped) {
            media?.let { it.close(); it.free() }
            return
        }
        if (media == null) {
            dropLeg(key, endInEngine = true, notice = "${name(key)} didn't answer.")
            return
        }
        leg.media = media
        leg.audioLeg = audio.addLeg(
            media,
            onConnected = { scope.launch { legHeard(key) } },
            onDropped = { scope.launch { legLeft(key) } },
        )
        callVideo?.addLeg(media)
    }

    private fun legHeard(key: String) {
        val leg = extraLegs[key] ?: return
        activeCall = activeCall?.let { call ->
            call.copy(others = call.others.map { if (it.key == key) it.copy(connected = true) else it })
        }
        scope.launch { onEngine { it.markCallConnected(leg.fingerprint) } }
    }

    /** A leg's media ended: theirs, or the first person's if they were moved up. */
    private fun legLeft(key: String) {
        if (key in extraLegs) {
            dropLeg(key, endInEngine = true, notice = "${name(key)} left the call.")
        } else if (activeCall?.fingerprint?.toHex() == key) {
            if (!firstPersonLeft()) endCall(CallEndReason.HUNG_UP, "Call ended.")
        }
    }

    /** Host: take someone off the call. */
    private fun dropLeg(key: String, endInEngine: Boolean, notice: String) {
        val leg = extraLegs.remove(key) ?: return
        val media = leg.media
        if (media != null) callVideo?.removeLeg(media)
        // removeLeg frees the media; without one in the mix, free it here.
        leg.audioLeg?.let { callAudio?.removeLeg(it) } ?: media?.let { it.close(); it.free() }
        leg.host?.release()
        activeCall = activeCall?.let { call -> call.copy(others = call.others.filter { it.key != key }) }
        if (endInEngine) scope.launch { runCatching { onEngine { it.endCall(leg.fingerprint, CallEndReason.HUNG_UP) } } }
        showNotice(notice)
        scope.launch { callRoom = onEngine { it.callRoom } }
    }

    /**
     * Host: the first person called has gone, but others are still on. The
     * call goes on with one of them in their place. False when nobody else is,
     * and the call is over.
     */
    private fun firstPersonLeft(): Boolean {
        val call = activeCall ?: return false
        if (call.role != CallRole.CALLER) return false
        val (key, leg) = extraLegs.entries.firstOrNull { it.value.media != null }?.toPair() ?: return false
        val gone = call.fingerprint
        scope.launch { runCatching { onEngine { it.endCall(gone, CallEndReason.HUNG_UP) } } }
        extraLegs.remove(key)
        callHost?.release()
        callHost = leg.host
        callMedia = leg.media
        activeCall = call.copy(
            fingerprint = leg.fingerprint,
            callId = leg.callId,
            group = true,
            others = call.others.filter { it.key != key },
        )
        showNotice("${name(gone.toHex())} left the call.")
        return true
    }

    /** Tear down local call state. Always safe to call twice. */
    private fun finishCall(summary: String?) {
        statsJob?.cancel()
        statsJob = null
        ringer.stop()
        Notifier.clearCall(context)
        videoSlot = null
        callVideo?.stop()
        callVideo = null
        callMedia = null
        sendingVideo = false
        receivingVideo = false
        canTurnOnVideo = false
        isCallMinimized = false
        askingToTurnOnVideo = false
        isCameraOn = false
        callAudio?.stop()
        callAudio = null
        callHost?.release()
        callHost = null
        // Their media is closed and freed with the audio; only the services are left.
        extraLegs.values.forEach { it.host?.release() }
        extraLegs.clear()
        callRoom = 0
        showingAddToCall = false
        activeCall = null
        isMuted = false
        isSpeaker = false
        CallService.stop(context)
        if (summary != null) showNotice(summary)
    }

    companion object {
        /**
         * Received files up to this size are fetched as soon as they arrive.
         * Larger ones wait for a tap: a transfer is a burst anyone watching the
         * connection can see, and its size is roughly the file's.
         */
        const val AUTO_DOWNLOAD_LIMIT = 12L * 1024 * 1024
    }
}
