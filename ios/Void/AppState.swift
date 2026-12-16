//  AppState.swift
//
//  The one place `VoidCore` meets SwiftUI state. Every screen in this app
//  reads from or writes through here — nothing below reimplements protocol
//  logic, and nothing above reaches into `VoidCore` directly except this
//  file, so there is exactly one place that has to get the FFI calling
//  convention right.
//
//  ## The engine is the source of truth
//
//  Contacts, their names and trust, and every message's history and delivery
//  state come from the engine's encrypted database (D-026), which survives
//  restarts. What is published here is a copy for the screens, refreshed after
//  each tick that changed something.
//
//  ## Threads
//
//  Engine calls go through `CoreQueue`, never the main thread: a tick holds
//  the engine's lock while it waits on the network. Tor bootstrap, the relay
//  circuit, call media, and file transfers run on their own threads, because
//  none of them needs the engine's lock while it waits.
//
//  ## Files (D-032)
//
//  A file is sealed by the core, uploaded over a circuit of its own, and only
//  then sent — its pointer goes through the ratchet like any message. Until
//  the pointer is queued it is a placeholder here, with its progress; after,
//  it is in the engine's history like everything else. Received files under
//  `autoDownloadLimit` are fetched as soon as their pointer arrives; larger
//  ones wait for a tap.
//
//  ## Locking (D-047)
//
//  Void locks again after the time away the user chose (`RelockAfter`),
//  asking for Face ID or the passcode — or, with a PIN set, the PIN, at launch
//  too. The duress PIN is typed into the same box: `KeyVault.destroy`, then
//  `VoidCore.duressDestroy`, then an empty Void (D-017).
//
//  ## What this does not yet do
//
//  - Ticks run only while the app is in the foreground, plus the half
//    minute or so iOS grants after leaving it; iOS suspends it otherwise
//    (see D-015 on what that means for cover traffic).

import Foundation
import LocalAuthentication
import SwiftUI
import UIKit

/// Bootstrap progress for the Tor circuit.
enum TorStatus {
    case notStarted
    case bootstrapping
    case connected
    case failed
}

/// An invitation made on this device, as the "show my code" screen needs it.
struct ShownInvite: Equatable {
    let id: Data
    let link: String
    let contactLabel: String
    /// Records still being parked on the relay: 0 means whoever opens the link
    /// can collect it now. `nil` until the first tick reports.
    var uploadRemaining: Int?
    /// Set once someone accepts it, to the name they now have here.
    var joinedName: String?
    /// And who they are.
    var joinedFingerprint: Data?
    var expired = false
}

/// An invitation the user opened, while it is collected and confirmed.
struct OpenedInvite: Equatable {
    enum Stage: Equatable {
        case fetching
        case ready(inviterName: String, fingerprint: Data)
        /// From someone the user is already connected with and has heard from.
        /// Connecting again is offered, not done: it is only needed when the
        /// other person does not see them.
        case alreadyConnected(name: String, fingerprint: Data)
        case failed(String)
    }

    let fetchId: Data
    var stage: Stage
    /// When it was opened, so the screen can say more the longer it waits.
    var openedAt = Date()
}

/// After "Connect": the handshake leaving this phone, then the other side
/// confirming they have it (D-038). Shown until then, so nobody puts their
/// phone away halfway and the other person never sees them join.
struct ConnectingContact: Equatable {
    let fingerprint: Data
    let name: String
    /// Records still to leave this phone. `nil` until the first tick reports.
    var remaining: Int?
    /// The most there were, for the progress bar.
    var total = 1
    /// They have the session: connected both ways.
    var confirmed = false
}

@MainActor
final class AppState: ObservableObject {
    @Published var conversations: [ConversationSummary] = []
    /// Group conversations (D-035), those the user left included.
    @Published private(set) var groups: [GroupSummary] = []
    /// The contacts the core last reported, from which — with `groups` — the
    /// conversation list is built.
    private var contactList: [VoidCore.ContactSummary] = []
    @Published var messagesByFingerprint: [Data: [MessageItem]] = [:]
    @Published private(set) var isOffline = true
    @Published private(set) var torStatus: TorStatus = .notStarted
    @Published private(set) var protectionAcknowledged = false
    @Published var lastError: String?
    /// A short-lived line at the top of the screen: someone accepted an
    /// invitation, a call ended, a call was missed.
    @Published var notice: String?
    @Published var showingNewContact = false

    /// The invitation the "show my code" screen is showing, if any.
    @Published private(set) var shownInvite: ShownInvite?
    /// The name put on invitations this user makes. Stored encrypted by the
    /// engine; empty until they choose one.
    @Published var inviteName = ""
    /// The invitation the user is opening, if any.
    @Published private(set) var openedInvite: OpenedInvite?
    /// The contact the user just connected with, while that finishes.
    @Published private(set) var connecting: ConnectingContact?
    /// A conversation the chat list should open: set from the add-contact
    /// screen, cleared by the list once it has.
    @Published var chatToOpen: Data?

    /// The call in progress, if any. At most one: the engine answers a second
    /// offer with "busy".
    @Published private(set) var activeCall: CallSession?
    /// A call waiting on the user reading the disclosure.
    @Published var pendingDisclosure: PendingCall?
    /// A video call's pictures, while one runs.
    @Published private(set) var callVideo: CallVideo?
    /// What the other end's video is doing.
    @Published private(set) var remoteVideo = RemoteVideoState()
    /// Quarter turns the other end's picture asks for.
    @Published private(set) var remoteRotation = 0
    /// Whether this end's camera is on, in a video call.
    @Published private(set) var isCameraOn = false
    /// What the call has carried, refreshed every second while it runs.
    @Published private(set) var callStats = CallStats()
    @Published private(set) var videoStats = CallVideo.VideoStats()
    /// This end's stream is video-sized: a video call, or a voice call whose
    /// camera was turned on (D-041).
    @Published private(set) var sendingVideo = false
    /// The other end's stream is video-sized.
    @Published private(set) var receivingVideo = false
    /// Whether the camera button can be offered: a video call, or a voice
    /// call whose other end can take a switch to video.
    @Published private(set) var canTurnOnVideo = false
    /// The call screen is tucked away so the rest of the app can be used; a
    /// bar at the top brings it back.
    @Published var isCallMinimized = false
    /// The user tapped the camera on a voice call: say what it costs first.
    @Published var askingToTurnOnVideo = false
    /// This user's fingerprint, under which their own profile picture is kept.
    @Published private(set) var ownFingerprint = Data()
    /// The user's own picture is being sealed and uploaded (D-042).
    @Published private(set) var updatingProfilePicture = false
    /// Which tab is showing — so a notification can bring the chats forward.
    @Published var selectedTab: MainTab = .chats

    /// Files still being sealed or uploaded, by contact — not in the engine's
    /// history until their pointer is sent.
    @Published private(set) var pendingUploads: [Data: [MessageItem]] = [:]
    /// Downloads in progress or failed, by attachment id.
    @Published private(set) var downloads: [Data: TransferProgress] = [:]

    /// Received files up to this size are fetched as soon as they arrive.
    /// Larger ones wait for a tap: a transfer is a burst anyone watching the
    /// connection can see, and its size is roughly the file's.
    static let autoDownloadLimit: UInt64 = 12 * 1024 * 1024

    /// Which direction the pending call goes, so the disclosure can say so.
    enum PendingCall: Equatable {
        case placing(Data, video: Bool)
        case answering(Data, video: Bool)

        var isAnswering: Bool {
            if case .answering = self { return true }
            return false
        }

        var isVideo: Bool {
            switch self {
            case .placing(_, let video), .answering(_, let video): return video
            }
        }

        var fingerprint: Data {
            switch self {
            case .placing(let fp, _), .answering(let fp, _): return fp
            }
        }
    }

    let backing: VaultBacking
    let fingerprintWords: String

    private let worker: CoreQueue
    private var tickTimer: CoreQueue.Timer?
    private let watchedInvites = WatchedInvites()
    /// The contact whose handshake progress the tick should report.
    private let watchedConnection = WatchedInvites()

    private var tor: TorClient?
    private var attaching = false
    private var reconnectPending = false
    private var reconnectDelay: TimeInterval = 5
    private var reconnectTask: Task<Void, Never>?

    /// The grace iOS gives after the user leaves the app, while it lasts.
    private var backgroundTask: UIBackgroundTaskIdentifier = .invalid
    /// When the app last left the foreground, if it has not come back since.
    private var backgroundedAt: Date?

    private var callHost: CallHost?
    private var callAudio: CallAudio?
    private var callMedia: CallMedia?
    /// Where the receiving thread finds the call's pictures, which a voice
    /// call gets only once someone turns a camera on.
    private let videoSlot = VideoSlot()
    private var statsTask: Task<Void, Never>?
    /// Uploads in flight, by placeholder id, so one can be cancelled or retried.
    private var uploads: [String: UploadJob] = [:]
    /// Downloads in flight, by attachment id.
    private var downloadHandles: [Data: AttachmentTransfer] = [:]
    private var progressTask: Task<Void, Never>?

    /// An upload this device started: what it is for, and how far it got.
    private final class UploadJob {
        let fingerprint: Data
        let placeholderId: String
        var transfer: AttachmentTransfer?
        init(fingerprint: Data, placeholderId: String) {
            self.fingerprint = fingerprint
            self.placeholderId = placeholderId
        }
    }

    /// Contacts the user found did not match when comparing codes. The engine
    /// has no state for a user's verdict — its key-changed state is for a key
    /// it saw rotate — so messaging to them is paused here, for this session.
    private var mismatched: Set<Data> = []

    private var noticeTask: Task<Void, Never>?

    /// The conversation on screen, whose new messages are read as they arrive.
    private var visibleConversation: Data?

    /// Answered on the system's call screen before the offer was read.
    private var answerWhenOffered = false

    /// How many more people the call this end hosts can take (D-053).
    @Published private(set) var callRoom = 0
    /// The adding-someone sheet on the call screen.
    @Published var showingAddToCall = false
    /// Host: everyone added to the call beyond the first person, by
    /// fingerprint.
    private var extraLegs: [Data: ExtraLeg] = [:]

    private struct ExtraLeg {
        var callId = Data()
        var host: CallHost?
        var media: CallMedia?
        var audioLeg: Int?
    }

    init(core: VoidCore, backing: VaultBacking, fingerprintWords: String) {
        worker = CoreQueue(core: core)
        self.backing = backing
        self.fingerprintWords = fingerprintWords
        // UI tests need to reach the screen under test without re-proving the
        // onboarding flow's own scroll/toggle gating on every run — that
        // gating is ProtectionScreen/DeviceLossScreen's job to get right, not
        // every test's job to fight through.
        if ProcessInfo.processInfo.arguments.contains("-uiTestsSkipOnboarding") {
            protectionAcknowledged = true
        }
        // Anything opened for viewing last time and not cleaned up.
        TempFiles.removeAll()
        Notifier.shared.onOpenConversation = { [weak self] id in self?.openFromNotification(id) }
        if let pending = Notifier.shared.takePendingConversation() {
            chatToOpen = pending
        }
        // D-052: the relay wakes this phone through Apple for messages and
        // calls once it has the tokens.
        PushCenter.shared.onTokens = { [worker] alert, voip in
            let production = PushCenter.production
            Task {
                _ = try? await worker.attempt {
                    try $0.setPushTokens(alert: alert, voip: voip, production: production)
                }
            }
        }
        PushCenter.shared.onAnswer = { [weak self] in self?.answeredOnCallScreen() }
        PushCenter.shared.onEnd = { [weak self] in self?.endedOnCallScreen() }
        Task { await loadStoredState() }
        connectTor()
        startTicking()
    }

    deinit {
        tickTimer?.cancel()
    }

    private func loadStoredState() async {
        let stored = await worker.run {
            core -> ([VoidCore.ContactSummary], [Data: [StoredMessage]], Bool, String, [GroupSummary]) in
            let contacts = core.contacts
            let groups = core.groups
            var histories: [Data: [StoredMessage]] = [:]
            for contact in contacts {
                histories[contact.fingerprint] = core.messages(with: contact.fingerprint)
            }
            for group in groups {
                histories[group.id] = core.messages(with: group.id)
            }
            return (contacts, histories, core.protectionAcknowledged, core.inviteName, groups)
        }
        for (fingerprint, history) in stored.1 {
            applyHistory(history, for: fingerprint)
        }
        groups = stored.4
        applyContacts(stored.0)
        if stored.2 {
            protectionAcknowledged = true
        }
        inviteName = stored.3
        loadProfilePictures()
        await loadRetention()
        readReceipts = await worker.run { $0.readReceipts }
        await loadPinState()
        await refreshBlocked()
        // A PIN is asked for at launch too, after the Face ID that released
        // the key.
        if pinState.hasPin && locksAtAll { isLocked = true }
    }

    func finishOnboarding() {
        protectionAcknowledged = true
        Task { _ = try? await worker.attempt { try $0.acknowledgeProtection() } }
    }

    // MARK: Ticking (FR-MSG-06)

    /// Once a second, on the core queue. The scheduler decides what, if
    /// anything, each tick sends — one frame per emission slot, whatever the
    /// app does — so ticking more often only lands each slot closer to its
    /// time. Invitations are collected inside the scheduler's own retrieval
    /// slots (D-025); there is no separate timer for them.
    private func startTicking() {
        let watched = watchedInvites
        let watchedConnection = watchedConnection
        let sent = SentRefresh()
        // Four times a slot (D-040: a slot is a second), so a slot is taken
        // within a quarter of a second of falling due rather than up to a
        // whole slot late. The engine decides what each slot carries; ticking
        // more often never sends more.
        tickTimer = worker.makeTimer(every: 0.25) { [weak self] core in
            let outcome = core.tick(nowMs: Clock.nowMs)
            let contactEvents = core.takeContactEvents()
            let callEvents = core.takeCallEvents()
            let profileChanges = core.takeProfileChanges()

            var changed = Set<Data>()
            var groups: [GroupSummary]?
            switch outcome {
            case .retrieved(let messages):
                changed.formUnion(messages.map(\.fingerprint))
                // A group may have been made, renamed, or changed members.
                groups = core.groups
            case .deposited, .refused:
                // A message may just have moved to "Sent". Reloading every
                // conversation for that is not free, and at a record a second
                // it can happen every second: once per second and a half at
                // most, and once more after the last one.
                sent.pending = true
            default:
                break
            }
            if sent.pending, Date().timeIntervalSince(sent.last) >= 1.5 {
                sent.pending = false
                sent.last = Date()
                changed.formUnion(core.contacts.map(\.fingerprint))
                changed.formUnion(core.groups.map(\.id))
            }
            var contacts: [VoidCore.ContactSummary]?
            if !contactEvents.isEmpty {
                contacts = core.contacts
                for case .added(_, let fingerprint, _, _) in contactEvents {
                    changed.insert(fingerprint)
                }
            }
            var histories: [Data: [StoredMessage]] = [:]
            for fingerprint in changed {
                histories[fingerprint] = core.messages(with: fingerprint)
            }
            var uploads: [Data: Int?] = [:]
            for id in watched.ids {
                uploads[id] = core.inviteUploadRemaining(id)
            }
            var connection: (fingerprint: Data, remaining: Int, heard: Bool)?
            if let fingerprint = watchedConnection.ids.first {
                connection = (
                    fingerprint, core.pendingRecords(for: fingerprint), core.heardFrom(fingerprint)
                )
            }
            // An invitation from someone the user already hears from is shown
            // as "already connected", not as a fresh one to accept.
            var readyHeard: [Data: Bool] = [:]
            for case .inviteReady(_, let fingerprint, _) in contactEvents {
                readyHeard[fingerprint] = core.heardFrom(fingerprint)
            }
            // Nothing happened and nothing is being watched: no need to
            // wake the interface four times a second.
            if case .waiting = outcome, contactEvents.isEmpty, callEvents.isEmpty, changed.isEmpty,
                watched.ids.isEmpty, connection == nil, profileChanges.isEmpty
            {
                return
            }
            let update = TickUpdate(
                outcome: outcome,
                contactEvents: contactEvents,
                callEvents: callEvents,
                contacts: contacts,
                groups: groups,
                histories: histories,
                inviteUploads: uploads,
                connection: connection,
                readyHeard: readyHeard,
                profileChanges: profileChanges
            )
            Task { @MainActor in self?.apply(update) }
        }
    }

    private struct TickUpdate {
        let outcome: VoidCore.TickResult
        let contactEvents: [ContactEvent]
        let callEvents: [CallEvent]
        let contacts: [VoidCore.ContactSummary]?
        let groups: [GroupSummary]?
        let histories: [Data: [StoredMessage]]
        let inviteUploads: [Data: Int?]
        let connection: (fingerprint: Data, remaining: Int, heard: Bool)?
        let readyHeard: [Data: Bool]
        let profileChanges: [Data]
    }

    private func apply(_ update: TickUpdate) {
        let offline = update.outcome == .offline
        if offline != isOffline { isOffline = offline }
        if isOffline {
            scheduleReconnect()
        } else {
            reconnectDelay = 5
        }
        if let groups = update.groups, groups != self.groups {
            self.groups = groups
            rebuildConversations()
        }
        for (fingerprint, history) in update.histories {
            applyHistory(history, for: fingerprint)
        }
        if let contacts = update.contacts {
            applyContacts(contacts)
        }
        if case .retrieved(let messages) = update.outcome {
            for message in messages where message.fingerprint != visibleConversation {
                if let index = conversations.firstIndex(where: { $0.id == message.fingerprint }) {
                    conversations[index].unread += 1
                }
            }
            sortConversations()
            for message in messages {
                announce(message)
            }
            if messages.contains(where: { $0.fingerprint == visibleConversation }) {
                markVisibleConversationRead()
            }
        }
        if !update.profileChanges.isEmpty {
            loadProfilePictures()
        }
        for (id, remaining) in update.inviteUploads where shownInvite?.id == id {
            shownInvite?.uploadRemaining = remaining
        }
        if let connection = update.connection, connecting?.fingerprint == connection.fingerprint {
            connecting?.remaining = connection.remaining
            connecting?.total = max(connecting?.total ?? 1, connection.remaining)
            if connection.heard {
                confirmConnection(connection.fingerprint)
            }
        }
        for event in update.contactEvents {
            handle(event, readyHeard: update.readyHeard)
        }
        for event in update.callEvents {
            handle(event)
        }
    }

    private func applyContacts(_ contacts: [VoidCore.ContactSummary]) {
        contactList = contacts
        rebuildConversations()
    }

    /// The conversation list: every contact, then every group, most recent
    /// first.
    private func rebuildConversations() {
        let people = contactList.map { contact in
            let existing = conversations.first { $0.id == contact.fingerprint }
            let last = messagesByFingerprint[contact.fingerprint]?.last
            return ConversationSummary(
                id: contact.fingerprint,
                name: contact.name,
                trust: mismatched.contains(contact.fingerprint) ? .keyChanged : contact.trust,
                lastMessage: last?.preview ?? existing?.lastMessage ?? "",
                unread: existing?.unread ?? 0,
                lastActivity: last?.timestamp ?? existing?.lastActivity,
                timer: contact.timer,
                needsReconnecting: contact.needsReconnecting
            )
        }
        let rooms = groups.map { group in
            let existing = conversations.first { $0.id == group.id }
            let last = messagesByFingerprint[group.id]?.last
            return ConversationSummary(
                id: group.id,
                name: Self.title(of: group),
                trust: .unverified,
                lastMessage: last?.preview ?? existing?.lastMessage ?? "",
                unread: existing?.unread ?? 0,
                lastActivity: last?.timestamp ?? existing?.lastActivity,
                group: group
            )
        }
        conversations = people + rooms
        sortConversations()
    }

    /// A group's name, or — for one made without a name — who is in it.
    static func title(of group: GroupSummary) -> String {
        if !group.name.isEmpty { return group.name }
        let others = group.members.filter { $0.name != "You" }.map(\.name)
        return others.isEmpty ? "Group" : others.joined(separator: ", ")
    }

    /// Most recent first; contacts with no messages yet, by name, after.
    private func sortConversations() {
        conversations.sort { a, b in
            switch (a.lastActivity, b.lastActivity) {
            case let (x?, y?): return x > y
            case (.some, .none): return true
            case (.none, .some): return false
            case (.none, .none):
                return a.name.localizedCaseInsensitiveCompare(b.name) == .orderedAscending
            }
        }
    }

    private func applyHistory(_ history: [StoredMessage], for fingerprint: Data) {
        let items = history.map { message in
            MessageItem(
                id: "m\(message.id)",
                text: message.text,
                isOutgoing: message.isOutgoing,
                delivery: message.delivery,
                timestamp: message.timestamp,
                attachment: message.attachment,
                transfer: message.attachment.flatMap { downloads[$0.id] },
                author: message.author,
                isNotice: message.isNotice
            )
        }
        messagesByFingerprint[fingerprint] = items
        if let index = conversations.firstIndex(where: { $0.id == fingerprint }),
            let last = items.last
        {
            conversations[index].lastMessage = last.preview
            conversations[index].lastActivity = last.timestamp
        }
        // Fetch what arrived, if it is small enough to fetch unasked.
        for item in items {
            guard let attachment = item.attachment, !item.isOutgoing, !attachment.isLocal,
                attachment.size <= Self.autoDownloadLimit, downloads[attachment.id] == nil
            else { continue }
            download(attachment, from: fingerprint)
        }
    }

    /// Everything a conversation shows: the engine's history, then any file
    /// of ours still on its way to the relay.
    func items(for fingerprint: Data) -> [MessageItem] {
        (messagesByFingerprint[fingerprint] ?? []) + (pendingUploads[fingerprint] ?? [])
    }

    private func refreshContacts() async {
        applyContacts(await worker.run { $0.contacts })
    }

    func openConversation(_ fingerprint: Data) {
        visibleConversation = fingerprint
        if let index = conversations.firstIndex(where: { $0.id == fingerprint }) {
            conversations[index].unread = 0
        }
        markVisibleConversationRead()
    }

    /// The conversation on screen, with Void in front, has been read: tell
    /// the engine, which sends a read receipt if the user allows them (D-051).
    func markVisibleConversationRead() {
        guard let fingerprint = visibleConversation, !isLocked,
            UIApplication.shared.applicationState == .active
        else { return }
        Task { _ = await worker.run { $0.markRead(fingerprint) } }
    }

    func closeConversation(_ fingerprint: Data) {
        if visibleConversation == fingerprint {
            visibleConversation = nil
        }
    }

    /// A message arrived: say so, unless the user is already looking at it.
    /// In the app, a line at the top; outside it — Void still running, in the
    /// half minute iOS allows after leaving or during a call — a notification
    /// saying as much as the user chose (`NotificationContent`).
    private func announce(_ message: VoidCore.ReceivedMessage) {
        let from = name(of: message.fingerprint)
        if UIApplication.shared.applicationState == .active {
            guard message.fingerprint != visibleConversation else { return }
            let body = message.text.isEmpty ? "Sent you something" : String(message.text.prefix(80))
            show(notice: "\(from): \(body)")
        } else {
            Notifier.shared.message(from: from, conversation: message.fingerprint, text: message.text)
        }
    }

    /// The user tapped a notification: bring that conversation forward.
    private func openFromNotification(_ id: Data) {
        selectedTab = .chats
        chatToOpen = id
    }

    private func show(notice text: String) {
        notice = text
        noticeTask?.cancel()
        noticeTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 5_000_000_000)
            guard !Task.isCancelled else { return }
            self?.notice = nil
        }
    }

    private func name(of fingerprint: Data) -> String {
        let name = conversations.first { $0.id == fingerprint }?.name ?? ""
        return name.isEmpty ? "Unnamed contact" : name
    }

    // MARK: Tor and the relay

    /// Bootstrap Arti off the main thread, then attach the relay.
    private func connectTor() {
        guard tor == nil, torStatus != .bootstrapping else { return }
        torStatus = .bootstrapping
        CoreThread.detach(name: "app.void.tor-bootstrap", qos: .utility) { [weak self] in
            let result = Result {
                try TorClient(
                    stateDirectory: AppDirectories.torState(),
                    cacheDirectory: AppDirectories.torCache()
                )
            }
            Task { @MainActor in self?.torBootstrapped(result) }
        }
    }

    private func torBootstrapped(_ result: Result<TorClient, Error>) {
        switch result {
        case .success(let client):
            tor = client
            attachRelay()
        case .failure:
            torStatus = .failed
            scheduleReconnect()
        }
    }

    /// Open a circuit to the relay and give it to the engine. Not on the core
    /// queue: connecting takes seconds to minutes, and the engine's lock is
    /// taken only once the circuit exists.
    private func attachRelay() {
        guard let tor, !attaching else { return }
        attaching = true
        let core = worker.core
        CoreThread.detach(name: "app.void.relay-attach", qos: .utility) { [weak self] in
            let attached =
                (try? core.attachTor(tor, onionAddress: RelayConfig.onionAddress, port: RelayConfig.port))
                != nil
            Task { @MainActor in self?.relayAttached(attached) }
        }
    }

    private func relayAttached(_ attached: Bool) {
        attaching = false
        if attached {
            torStatus = .connected
            reconnectDelay = 5
            loadProfilePictures()
        } else {
            torStatus = .failed
            scheduleReconnect()
        }
    }

    /// Offline with a way back: try again, waiting twice as long each time,
    /// from five seconds up to five minutes. Nothing is ever sent any other way
    /// meanwhile (FR-TRANS-05); messages wait in the outbox.
    private func scheduleReconnect() {
        guard !reconnectPending, !attaching, torStatus != .bootstrapping else { return }
        reconnectPending = true
        let delay = reconnectDelay
        reconnectDelay = min(reconnectDelay * 2, 300)
        reconnectTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
            guard !Task.isCancelled, let self else { return }
            self.reconnectPending = false
            if self.tor == nil {
                self.connectTor()
            } else if self.isOffline {
                self.attachRelay()
            }
        }
    }

    // MARK: Leaving and coming back

    /// The user switched to another app. Adding a contact almost always means
    /// doing so — to send the link in Messages, or to copy one from there —
    /// so keep ticking through the grace iOS allows (about thirty seconds):
    /// enough for an invitation that is still uploading, or one being
    /// collected, to finish rather than freeze half done.
    func enteredBackground() {
        backgroundedAt = Date()
        guard backgroundTask == .invalid else { return }
        backgroundTask = UIApplication.shared.beginBackgroundTask(withName: "app.void.finish-up") {
            [weak self] in
            Task { @MainActor in self?.endBackgroundTask() }
        }
    }

    /// Back in the foreground. iOS cut the connection while the app was
    /// suspended, usually without anything noticing, so waiting for a tick to
    /// time out — and then for the backoff, which may have grown to minutes
    /// while the phone was away — left the app doing nothing for minutes after
    /// every return. Reconnect now instead, on a fresh circuit if the app was
    /// gone long enough for the old one to be dead.
    func becameActive() {
        endBackgroundTask()
        let away = backgroundedAt.map { Date().timeIntervalSince($0) } ?? 0
        if backgroundedAt != nil { relockIfDue(away: away) }
        backgroundedAt = nil
        markVisibleConversationRead()
        PushCenter.shared.clearMessagePushes()
        reconnectDelay = 5
        reconnectTask?.cancel()
        reconnectTask = nil
        reconnectPending = false
        if tor == nil {
            if torStatus != .bootstrapping { connectTor() }
        } else if isOffline || torStatus == .failed || away > 20 {
            attachRelay()
        }
    }

    private func endBackgroundTask() {
        guard backgroundTask != .invalid else { return }
        UIApplication.shared.endBackgroundTask(backgroundTask)
        backgroundTask = .invalid
    }

    // MARK: Invitations made here (FR-DISC-01)

    /// Make an invitation for one person and show its code. `contactLabel` is
    /// what they will be called here once they accept; it never leaves this
    /// device. Works offline: the invitation waits in the outbox until the
    /// relay is reachable, and the screen says so.
    func createInvite(for contactLabel: String) {
        let myLabel = inviteName.trimmingCharacters(in: .whitespacesAndNewlines)
        let label = contactLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        Task {
            do {
                let created = try await worker.attempt { core -> (link: String, id: Data) in
                    if core.inviteName != myLabel {
                        try core.setInviteName(myLabel)
                    }
                    return try core.createInvite(
                        relay: RelayConfig.address,
                        myLabel: myLabel,
                        contactLabel: label,
                        now: Clock.nowSeconds,
                        ttlSeconds: 24 * 60 * 60
                    )
                }
                if let previous = shownInvite?.id {
                    watchedInvites.remove(previous)
                }
                watchedInvites.insert(created.id)
                shownInvite = ShownInvite(id: created.id, link: created.link, contactLabel: label)
            } catch {
                lastError = error.localizedDescription
            }
        }
    }

    /// Stop showing the code. The invitation stays open: whoever it was given
    /// to can still accept it until it expires.
    func dismissShownInvite() {
        if let id = shownInvite?.id {
            watchedInvites.remove(id)
        }
        shownInvite = nil
    }

    /// Withdraw the shown invitation entirely.
    func cancelShownInvite() {
        guard let id = shownInvite?.id else { return }
        dismissShownInvite()
        Task { _ = await worker.run { $0.cancelInvite(id) } }
    }

    // MARK: Invitations opened here

    /// Open a scanned or pasted link and start collecting the invitation.
    func openInvite(_ link: String) {
        // A whole pasted message, not just the link, is fine.
        let trimmed = findVoidLink(in: link) ?? link.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        let previous = openedInvite?.fetchId
        Task {
            do {
                let fetchId = try await worker.attempt {
                    try $0.openInvite(link: trimmed, now: Clock.nowSeconds)
                }
                // The same code scanned again — or tapped again — is the same
                // fetch, and keeps what it has collected. Only a different one
                // replaces it.
                if let previous, previous != fetchId {
                    _ = await worker.run { $0.cancelFetch(previous) }
                }
                // A full link is ready at once; its ready event may already be
                // queued, so do not overwrite a stage it has set.
                if openedInvite?.fetchId != fetchId {
                    openedInvite = OpenedInvite(fetchId: fetchId, stage: .fetching)
                }
            } catch VoidError.badArgument {
                lastError = "That isn't a Void invitation link."
            } catch {
                lastError = error.localizedDescription
            }
        }
    }

    /// Connect using the invitation that arrived. `name` may be empty to keep
    /// the one it carried; `firstMessage` may be empty. `again` connects with
    /// someone already a contact, after the user said to.
    ///
    /// The sheet stays open afterwards, showing the handshake leave and then
    /// the other side confirm: the step most often lost was someone putting
    /// their phone away the moment they tapped Connect.
    func confirmOpenedInvite(name: String, firstMessage: String, again: Bool = false) {
        guard let opened = openedInvite else { return }
        let inviterName: String
        switch opened.stage {
        case .ready(let invited, _): inviterName = invited
        case .alreadyConnected(let known, _) where again: inviterName = known
        default: return
        }
        let localName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let message = firstMessage.trimmingCharacters(in: .whitespacesAndNewlines)
        Task {
            do {
                let (fingerprint, contacts, history, remaining) = try await worker.attempt {
                    core -> (Data, [VoidCore.ContactSummary], [StoredMessage], Int) in
                    let fingerprint =
                        again
                        ? try core.confirmInviteAgain(
                            fetchId: opened.fetchId, localName: localName,
                            firstMessage: message, now: Clock.nowSeconds)
                        : try core.confirmInvite(
                            fetchId: opened.fetchId, localName: localName,
                            firstMessage: message, now: Clock.nowSeconds)
                    return (
                        fingerprint, core.contacts, core.messages(with: fingerprint),
                        core.pendingRecords(for: fingerprint)
                    )
                }
                openedInvite = nil
                applyHistory(history, for: fingerprint)
                applyContacts(contacts)
                let shown = localName.isEmpty ? inviterName : localName
                connecting = ConnectingContact(
                    fingerprint: fingerprint, name: shown.isEmpty ? "them" : shown,
                    remaining: remaining, total: max(1, remaining))
                watchedConnection.removeAll()
                watchedConnection.insert(fingerprint)
            } catch VoidError.alreadyConnected {
                if case .ready(let invited, let fingerprint) = opened.stage {
                    openedInvite?.stage = .alreadyConnected(
                        name: knownName(fingerprint) ?? invited, fingerprint: fingerprint)
                }
            } catch {
                openedInvite = nil
                lastError = error.localizedDescription
            }
        }
    }

    /// The other side has the session: tell the screen, or the user if the
    /// screen is gone.
    private func confirmConnection(_ fingerprint: Data) {
        guard let current = connecting, current.fingerprint == fingerprint, !current.confirmed else {
            return
        }
        connecting?.confirmed = true
        connecting?.remaining = 0
        watchedConnection.remove(fingerprint)
        if !showingNewContact {
            show(notice: "You're connected with \(current.name).")
        }
    }

    /// The user closed the screen showing the connection finish.
    func dismissConnecting() {
        if let current = connecting, !current.confirmed {
            // Still collected and confirmed in the background; the notice
            // comes when it is.
            return
        }
        connecting = nil
        watchedConnection.removeAll()
    }

    /// Stop showing a connection that is still finishing, to add someone
    /// else. It finishes regardless; nothing more is said about it.
    func stopShowingConnection() {
        connecting = nil
        watchedConnection.removeAll()
    }

    /// Open the conversation with whoever the user just connected with, or was
    /// already connected with.
    func openConnected(_ fingerprint: Data) {
        connecting = nil
        watchedConnection.removeAll()
        if let opened = openedInvite {
            Task { _ = await worker.run { $0.cancelFetch(opened.fetchId) } }
        }
        openedInvite = nil
        showingNewContact = false
        chatToOpen = fingerprint
    }

    /// The add-contact screen was closed. A code being shown stays valid, an
    /// invitation being collected keeps being collected — the screen comes
    /// back when it is ready — and a connection finishing keeps finishing.
    func newContactScreenClosed() {
        dismissShownInvite()
        if case .failed = openedInvite?.stage {
            cancelOpenedInvite()
        }
        dismissConnecting()
    }

    private func knownName(_ fingerprint: Data) -> String? {
        contactList.first(where: { $0.fingerprint == fingerprint })?.name
    }

    func cancelOpenedInvite() {
        guard let id = openedInvite?.fetchId else { return }
        openedInvite = nil
        Task { _ = await worker.run { $0.cancelFetch(id) } }
    }

    private func handle(_ event: ContactEvent, readyHeard: [Data: Bool] = [:]) {
        switch event {
        case .added(let inviteId, let fingerprint, let name, _):
            watchedInvites.remove(inviteId)
            let who = name.isEmpty ? "Someone" : name
            if shownInvite?.id == inviteId {
                shownInvite?.joinedName = who
                shownInvite?.joinedFingerprint = fingerprint
            }
            show(notice: "\(who) accepted your invitation.")
        case .inviteExpired(let inviteId):
            watchedInvites.remove(inviteId)
            if shownInvite?.id == inviteId {
                shownInvite?.expired = true
            }
        case .inviteReady(let fetchId, let fingerprint, let inviterName):
            if openedInvite?.fetchId == fetchId || openedInvite == nil {
                let stage: OpenedInvite.Stage =
                    readyHeard[fingerprint] == true
                    ? .alreadyConnected(name: knownName(fingerprint) ?? inviterName, fingerprint: fingerprint)
                    : .ready(inviterName: inviterName, fingerprint: fingerprint)
                openedInvite = OpenedInvite(fetchId: fetchId, stage: stage)
                // Collected while the screen was closed: bring it back.
                if !showingNewContact { showingNewContact = true }
            }
        case .inviteFailed(let fetchId, let reason):
            if openedInvite?.fetchId == fetchId {
                openedInvite?.stage = .failed(reason.explanation)
            }
        case .confirmed(let fingerprint):
            confirmConnection(fingerprint)
            // A contact just made has not had this user's picture.
            Task { _ = await worker.run { $0.sendProfilePicture(to: fingerprint, now: Clock.nowSeconds) } }
        case .changed(let fingerprint):
            Task {
                await refreshContacts()
                await reloadHistory(fingerprint)
            }
        case .historyChanged:
            Task { await reloadAllHistories() }
        }
    }

    /// Read one conversation's history again from the engine.
    private func reloadHistory(_ fingerprint: Data) async {
        let history = await worker.run { $0.messages(with: fingerprint) }
        applyHistory(history, for: fingerprint)
    }

    /// Read every loaded history again — after messages expired or a
    /// history was cleared, so nothing deleted stays on screen.
    private func reloadAllHistories() async {
        let ids = Array(messagesByFingerprint.keys)
        let histories = await worker.run { core -> [Data: [StoredMessage]] in
            var out: [Data: [StoredMessage]] = [:]
            for id in ids { out[id] = core.messages(with: id) }
            return out
        }
        for (id, history) in histories {
            applyHistory(history, for: id)
            if history.isEmpty, let index = conversations.firstIndex(where: { $0.id == id }) {
                conversations[index].lastMessage = ""
            }
        }
    }

    // MARK: Sending

    func send(to fingerprint: Data, text: String) {
        // Shown at once as "Waiting to send", then replaced by the stored copy.
        var items = messagesByFingerprint[fingerprint] ?? []
        let pending = MessageItem(
            id: "q\(UUID().uuidString)",
            text: text,
            isOutgoing: true,
            delivery: .queued,
            timestamp: Date()
        )
        items.append(pending)
        messagesByFingerprint[fingerprint] = items
        if let index = conversations.firstIndex(where: { $0.id == fingerprint }) {
            conversations[index].lastMessage = pending.preview
            conversations[index].lastActivity = pending.timestamp
            sortConversations()
        }
        Task {
            do {
                let history = try await worker.attempt { core -> [StoredMessage] in
                    try core.send(to: fingerprint, text: text, now: Clock.nowSeconds)
                    return core.messages(with: fingerprint)
                }
                applyHistory(history, for: fingerprint)
            } catch {
                lastError = error.localizedDescription
                applyHistory(await worker.run { $0.messages(with: fingerprint) }, for: fingerprint)
            }
        }
    }

    // MARK: Files (D-032)

    /// A file the user chose to send, already written somewhere private — a
    /// photo re-encoded without its metadata, a copy of a document.
    struct OutgoingFile {
        let url: URL
        let name: String
        let mime: String
        var width = 0
        var height = 0
        var caption = ""
        /// Whether `url` is Void's own copy, to delete once sealed.
        var deleteAfterSealing = true
    }

    /// Seal, upload, then send a file. Shows at once as a placeholder with its
    /// progress; becomes an ordinary message in the history once its pointer
    /// is queued.
    func sendFile(_ file: OutgoingFile, to fingerprint: Data) {
        let placeholderId = "p\(UUID().uuidString)"
        let size = (try? file.url.resourceValues(forKeys: [.fileSizeKey]).fileSize).map(UInt64.init) ?? 0
        guard size <= VoidCore.maxAttachmentBytes else {
            lastError = VoidError.tooLarge.localizedDescription
            if file.deleteAfterSealing { try? FileManager.default.removeItem(at: file.url) }
            return
        }
        let placeholder = MessageItem(
            id: placeholderId,
            text: file.caption,
            isOutgoing: true,
            delivery: .queued,
            timestamp: Date(),
            attachment: AttachmentInfo(
                id: Data(), size: size, width: file.width, height: file.height,
                name: file.name, mime: file.mime, isLocal: false),
            transfer: TransferProgress(direction: .upload, fraction: 0)
        )
        pendingUploads[fingerprint, default: []].append(placeholder)
        let job = UploadJob(fingerprint: fingerprint, placeholderId: placeholderId)
        uploads[placeholderId] = job
        if let index = conversations.firstIndex(where: { $0.id == fingerprint }) {
            conversations[index].lastMessage = placeholder.preview
            conversations[index].lastActivity = placeholder.timestamp
            sortConversations()
        }

        let core = worker.core
        CoreThread.detach(name: "app.void.attachment-seal", qos: .userInitiated) { [weak self] in
            let sealed = Result {
                try core.prepareAttachment(
                    fileAt: file.url, name: file.name, mime: file.mime, width: file.width,
                    height: file.height, caption: file.caption)
            }
            if file.deleteAfterSealing {
                try? FileManager.default.removeItem(at: file.url)
            }
            Task { @MainActor in self?.sealed(sealed, job: job) }
        }
    }

    private func sealed(_ result: Result<AttachmentTransfer, Error>, job: UploadJob) {
        switch result {
        case .failure(let error):
            failUpload(job, error.localizedDescription)
        case .success(let transfer):
            job.transfer = transfer
            updatePlaceholder(job) { item in
                item.attachment = item.attachment.map {
                    AttachmentInfo(
                        id: transfer.id, size: $0.size, width: $0.width, height: $0.height,
                        name: $0.name, mime: $0.mime, isLocal: true)
                }
            }
            upload(job)
        }
    }

    /// Upload, or try again after a failure. Chunks the relay already holds
    /// are acknowledged, not sent twice.
    private func upload(_ job: UploadJob) {
        guard let transfer = job.transfer else { return }
        guard let tor else {
            failUpload(job, "Waiting for the network. Try again once Void is connected.")
            return
        }
        updatePlaceholder(job) { $0.transfer = TransferProgress(direction: .upload, fraction: 0) }
        watchProgress()
        let background = BackgroundWork.begin("app.void.attachment-upload")
        CoreThread.detach(name: "app.void.attachment-upload", qos: .userInitiated) { [weak self] in
            let uploaded = Result { try transfer.upload(tor: tor) }
            Task { @MainActor in
                BackgroundWork.end(background)
                self?.uploaded(uploaded, job: job)
            }
        }
    }

    private func uploaded(_ result: Result<Void, Error>, job: UploadJob) {
        guard uploads[job.placeholderId] != nil, let transfer = job.transfer else { return }
        if case .failure(let error) = result {
            failUpload(job, Self.transferFailure(error, upload: true))
            return
        }
        let fingerprint = job.fingerprint
        Task {
            do {
                let history = try await worker.attempt { core -> [StoredMessage] in
                    try core.sendAttachment(transfer, to: fingerprint, now: Clock.nowSeconds)
                    return core.messages(with: fingerprint)
                }
                uploads[job.placeholderId] = nil
                pendingUploads[fingerprint]?.removeAll { $0.id == job.placeholderId }
                applyHistory(history, for: fingerprint)
            } catch {
                failUpload(job, error.localizedDescription)
            }
        }
    }

    private func failUpload(_ job: UploadJob, _ message: String) {
        updatePlaceholder(job) { item in
            item.transfer = TransferProgress(
                direction: .upload, fraction: item.transfer?.fraction ?? 0, failure: message)
        }
    }

    private func updatePlaceholder(_ job: UploadJob, _ change: (inout MessageItem) -> Void) {
        guard var items = pendingUploads[job.fingerprint],
            let index = items.firstIndex(where: { $0.id == job.placeholderId })
        else { return }
        change(&items[index])
        pendingUploads[job.fingerprint] = items
    }

    /// Try a failed upload again.
    func retryUpload(_ placeholderId: String) {
        guard let job = uploads[placeholderId] else { return }
        if job.transfer == nil {
            discardUpload(placeholderId)
        } else {
            upload(job)
        }
    }

    /// Give up on an upload. Nothing was sent; the sealed copy goes with the
    /// next sweep, since no message points at it.
    func discardUpload(_ placeholderId: String) {
        guard let job = uploads.removeValue(forKey: placeholderId) else { return }
        job.transfer?.cancel()
        pendingUploads[job.fingerprint]?.removeAll { $0.id == placeholderId }
    }

    /// Fetch a received file over a circuit of its own.
    func download(_ attachment: AttachmentInfo, from fingerprint: Data) {
        if let existing = downloads[attachment.id], existing.failure == nil { return }
        guard let tor else {
            setDownload(attachment.id, fingerprint, TransferProgress(
                direction: .download, fraction: 0, failure: "Waiting for the network."))
            return
        }
        setDownload(attachment.id, fingerprint, TransferProgress(direction: .download, fraction: 0))
        let id = attachment.id
        Task {
            let transfer = await worker.run { $0.openAttachment(id: id) }
            guard let transfer else {
                setDownload(id, fingerprint, TransferProgress(
                    direction: .download, fraction: 0, failure: "This file is no longer here."))
                return
            }
            downloadHandles[id] = transfer
            watchProgress()
            let background = BackgroundWork.begin("app.void.attachment-download")
            CoreThread.detach(name: "app.void.attachment-download", qos: .userInitiated) { [weak self] in
                let fetched = Result { try transfer.download(tor: tor) }
                Task { @MainActor in
                    BackgroundWork.end(background)
                    self?.downloaded(fetched, id: id, from: fingerprint)
                }
            }
        }
    }

    private func downloaded(_ result: Result<Void, Error>, id: Data, from fingerprint: Data) {
        downloadHandles[id] = nil
        switch result {
        case .success:
            downloads[id] = nil
            Task { applyHistory(await worker.run { $0.messages(with: fingerprint) }, for: fingerprint) }
        case .failure(let error):
            setDownload(id, fingerprint, TransferProgress(
                direction: .download, fraction: 0, failure: Self.transferFailure(error, upload: false)))
        }
    }

    private func setDownload(_ id: Data, _ fingerprint: Data, _ progress: TransferProgress?) {
        downloads[id] = progress
        guard var items = messagesByFingerprint[fingerprint] else { return }
        for index in items.indices where items[index].attachment?.id == id {
            items[index].transfer = progress
        }
        messagesByFingerprint[fingerprint] = items
    }

    /// While anything is moving, read its progress four times a second.
    private func watchProgress() {
        guard progressTask == nil else { return }
        progressTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 250_000_000)
                guard let self else { return }
                if !self.refreshProgress() {
                    self.progressTask = nil
                    return
                }
            }
        }
    }

    /// Returns whether anything is still moving.
    private func refreshProgress() -> Bool {
        var moving = false
        for job in uploads.values {
            guard let transfer = job.transfer else { continue }
            let fraction = transfer.fraction
            updatePlaceholder(job) { item in
                if item.transfer?.failure == nil {
                    item.transfer?.fraction = fraction
                    moving = true
                }
            }
        }
        for (id, transfer) in downloadHandles {
            moving = true
            let fraction = transfer.fraction
            for (fingerprint, items) in messagesByFingerprint
            where items.contains(where: { $0.attachment?.id == id }) {
                setDownload(id, fingerprint, TransferProgress(direction: .download, fraction: fraction))
            }
        }
        return moving
    }

    private static func transferFailure(_ error: Error, upload: Bool) -> String {
        switch error as? VoidError {
        case .offline?:
            // The core already tried several fresh circuits before saying so.
            return "Couldn't reach the relay after several tries. Check your connection, then tap Retry."
        case .expired?:
            return "The relay no longer has this file. Ask them to send it again."
        case .cancelled?:
            return "Cancelled."
        default:
            return upload ? "The relay didn't take the file. Try again later." : "This file didn't arrive intact."
        }
    }

    /// The bytes of a file this phone holds — for showing an image. Off the
    /// core queue: opening never needs the engine's lock once its key is known.
    func attachmentData(_ attachment: AttachmentInfo) async -> Data? {
        let core = worker.core
        return await withCheckedContinuation { continuation in
            CoreThread.detach(name: "app.void.attachment-read", qos: .userInitiated) {
                continuation.resume(returning: core.readAttachment(id: attachment.id))
            }
        }
    }

    /// A file written out in the clear for a viewer or the share sheet. The
    /// caller removes it with `TempFiles.remove` when done.
    func exportAttachment(_ attachment: AttachmentInfo) async -> URL? {
        let core = worker.core
        let url = TempFiles.path(named: attachment.name)
        return await withCheckedContinuation { continuation in
            CoreThread.detach(name: "app.void.attachment-export", qos: .userInitiated) {
                let written = (try? core.exportAttachment(id: attachment.id, to: url)) != nil
                continuation.resume(returning: written ? url : nil)
            }
        }
    }

    // MARK: Profile pictures (D-042)

    /// Picture fetches in flight, by attachment id.
    private var profileFetches: Set<Data> = []

    /// Show every profile picture this phone knows, fetching any that is not
    /// here yet.
    func loadProfilePictures() {
        Task {
            let (me, pictures) = await worker.run { core in (core.ownFingerprint, core.profilePictures) }
            ownFingerprint = me
            ProfilePictures.shared.keepOnly(Set(pictures.map(\.owner)))
            for picture in pictures {
                if picture.isLocal {
                    showProfilePicture(picture)
                } else {
                    fetchProfilePicture(picture)
                }
            }
        }
    }

    private func showProfilePicture(_ picture: VoidCore.ProfilePicture) {
        guard ProfilePictures.shared.id(for: picture.owner) != picture.id else { return }
        let core = worker.core
        CoreThread.detach(name: "app.void.profile-read", qos: .utility) {
            let image = core.readAttachment(id: picture.id)
                .flatMap(UIImage.init(data:))
                .map { $0.preparingThumbnail(of: CGSize(width: 320, height: 320)) ?? $0 }
            Task { @MainActor in
                ProfilePictures.shared.set(image, id: image == nil ? nil : picture.id, for: picture.owner)
            }
        }
    }

    private func fetchProfilePicture(_ picture: VoidCore.ProfilePicture) {
        guard let tor, !profileFetches.contains(picture.id) else { return }
        profileFetches.insert(picture.id)
        Task {
            guard let transfer = await worker.run({ $0.openAttachment(id: picture.id) }) else {
                profileFetches.remove(picture.id)
                return
            }
            CoreThread.detach(name: "app.void.profile-fetch", qos: .utility) { [weak self] in
                let fetched = (try? transfer.download(tor: tor)) != nil
                Task { @MainActor in
                    self?.profileFetches.remove(picture.id)
                    if fetched {
                        self?.showProfilePicture(
                            VoidCore.ProfilePicture(owner: picture.owner, id: picture.id, isLocal: true))
                    }
                }
            }
        }
    }

    /// Make `image` this user's picture: square it, seal it, park it on the
    /// relay, and send every contact the reference.
    func setProfilePicture(_ image: UIImage) {
        guard let tor else {
            lastError = "Void isn't connected yet. Try again once it is."
            return
        }
        guard let file = OutgoingMedia.prepareProfilePicture(image) else {
            lastError = "That photo couldn't be used."
            return
        }
        updatingProfilePicture = true
        let core = worker.core
        CoreThread.detach(name: "app.void.profile-upload", qos: .userInitiated) { [weak self] in
            let result = Result { () -> AttachmentTransfer in
                defer { try? FileManager.default.removeItem(at: file.url) }
                let transfer = try core.prepareAttachment(
                    fileAt: file.url, name: file.name, mime: file.mime, width: file.width,
                    height: file.height, caption: "")
                try transfer.upload(tor: tor)
                return transfer
            }
            Task { @MainActor in self?.profilePictureUploaded(result) }
        }
    }

    private func profilePictureUploaded(_ result: Result<AttachmentTransfer, Error>) {
        switch result {
        case .failure(let error):
            updatingProfilePicture = false
            lastError = Self.transferFailure(error, upload: true)
        case .success(let transfer):
            Task {
                do {
                    try await worker.attempt { try $0.setProfilePicture(transfer, now: Clock.nowSeconds) }
                } catch {
                    lastError = error.localizedDescription
                }
                updatingProfilePicture = false
                loadProfilePictures()
            }
        }
    }

    /// Stop showing a picture, here and to every contact.
    func removeProfilePicture() {
        Task {
            do {
                try await worker.attempt { try $0.setProfilePicture(nil, now: Clock.nowSeconds) }
                ProfilePictures.shared.set(nil, id: nil, for: ownFingerprint)
            } catch {
                lastError = error.localizedDescription
            }
            loadProfilePictures()
        }
    }

    // MARK: Groups (D-035)

    /// Make a group with `members`, all contacts. Calls `opened` with its id
    /// once it exists, so the screen can go straight to it.
    func createGroup(name: String, members: [Data], opened: @escaping (Data) -> Void) {
        Task {
            do {
                let (id, groups, history) = try await worker.attempt {
                    core -> (Data, [GroupSummary], [StoredMessage]) in
                    let id = try core.createGroup(name: name, members: members, now: Clock.nowSeconds)
                    return (id, core.groups, core.messages(with: id))
                }
                self.groups = groups
                applyHistory(history, for: id)
                rebuildConversations()
                opened(id)
            } catch {
                lastError = error.localizedDescription
            }
        }
    }

    /// Set who is in a group the user made: everyone but the user.
    func setGroupMembers(_ id: Data, members: [Data]) {
        groupChange(id) { try $0.setGroupMembers(id, members: members, now: Clock.nowSeconds) }
    }

    func renameGroup(_ id: Data, to name: String) {
        groupChange(id) { try $0.renameGroup(id, to: name, now: Clock.nowSeconds) }
    }

    /// Leave a group; for the user who made it, close it for everyone.
    func leaveGroup(_ id: Data) {
        groupChange(id) { try $0.leaveGroup(id, now: Clock.nowSeconds) }
    }

    private func groupChange(_ id: Data, _ change: @escaping @Sendable (VoidCore) throws -> Void) {
        Task {
            do {
                let (groups, history) = try await worker.attempt {
                    core -> ([GroupSummary], [StoredMessage]) in
                    try change(core)
                    return (core.groups, core.messages(with: id))
                }
                self.groups = groups
                applyHistory(history, for: id)
                rebuildConversations()
            } catch {
                lastError = error.localizedDescription
            }
        }
    }

    // MARK: Contacts

    /// Change the name this device shows for a contact. Never transmitted.
    func renameContact(_ fingerprint: Data, to name: String) {
        Task {
            do {
                let contacts = try await worker.attempt { core -> [VoidCore.ContactSummary] in
                    try core.renameContact(fingerprint, to: name)
                    return core.contacts
                }
                applyContacts(contacts)
            } catch {
                lastError = error.localizedDescription
            }
        }
    }

    // MARK: Removing and blocking (D-047)

    /// Remove a contact, and with `deleteHistory` everything said with them.
    /// They are not told.
    func removeContact(_ fingerprint: Data, deleteHistory: Bool) {
        manageContact(fingerprint, deleteHistory: deleteHistory) { core in
            try core.removeContact(fingerprint, deleteHistory: deleteHistory)
        }
    }

    /// Remove a contact and refuse any connection from them from now on.
    func blockContact(_ fingerprint: Data, deleteHistory: Bool) {
        manageContact(fingerprint, deleteHistory: deleteHistory) { core in
            try core.blockContact(fingerprint, deleteHistory: deleteHistory, now: Clock.nowSeconds)
        }
        Task { await refreshBlocked() }
    }

    private func manageContact(
        _ fingerprint: Data, deleteHistory: Bool, _ change: @escaping @Sendable (VoidCore) throws -> Void
    ) {
        Task {
            do {
                let contacts = try await worker.attempt { core -> [VoidCore.ContactSummary] in
                    try change(core)
                    return core.contacts
                }
                if deleteHistory {
                    messagesByFingerprint[fingerprint] = nil
                }
                if chatToOpen == fingerprint { chatToOpen = nil }
                applyContacts(contacts)
                ProfilePictures.shared.set(nil, id: nil, for: fingerprint)
            } catch {
                lastError = error.localizedDescription
            }
        }
    }

    @Published private(set) var blockedContacts: [VoidCore.BlockedContact] = []

    func refreshBlocked() async {
        blockedContacts = await worker.run { $0.blockedContacts }
    }

    func unblock(_ fingerprint: Data) {
        Task {
            do {
                try await worker.attempt { try $0.unblockContact(fingerprint) }
                await refreshBlocked()
            } catch {
                lastError = error.localizedDescription
            }
        }
    }

    // MARK: Disappearing messages and history (D-047)

    func setDisappearingTimer(_ timer: DisappearingTimer, for fingerprint: Data) {
        Task {
            do {
                let contacts = try await worker.attempt { core -> [VoidCore.ContactSummary] in
                    try core.setDisappearingTimer(timer, for: fingerprint, now: Clock.nowSeconds)
                    return core.contacts
                }
                applyContacts(contacts)
                await reloadHistory(fingerprint)
            } catch {
                lastError = error.localizedDescription
            }
        }
    }

    @Published private(set) var retention: RetentionPolicy = .thirtyDays

    /// Whether read receipts go out and come in (D-051).
    @Published private(set) var readReceipts = true

    func setReadReceipts(_ on: Bool) {
        readReceipts = on
        Task {
            do {
                try await worker.attempt { try $0.setReadReceipts(on) }
            } catch {
                lastError = error.localizedDescription
                readReceipts = await worker.run { $0.readReceipts }
            }
        }
    }

    func loadRetention() async {
        retention = await worker.run { $0.retention }
    }

    func setRetention(_ policy: RetentionPolicy) {
        retention = policy
        Task {
            do {
                try await worker.attempt { try $0.setRetention(policy, now: Clock.nowSeconds) }
                await reloadAllHistories()
            } catch {
                lastError = error.localizedDescription
                await loadRetention()
            }
        }
    }

    // MARK: Locking (D-047)

    /// Whether the lock screen covers everything.
    @Published private(set) var isLocked = false {
        // Whatever was behind the lock screen is seen only now.
        didSet { if oldValue && !isLocked { markVisibleConversationRead() } }
    }
    /// What the app does after the duress PIN: start again, empty.
    var onDuress: (() -> Void)?
    /// Restores a recovery file over this fresh Void (`AppStateBox.restore`).
    var onRestore: ((Data, String) async -> String?)?

    /// Stop ticking and let everything queued on the core finish, before
    /// this engine is let go.
    func shutDown() async {
        tickTimer?.cancel()
        tickTimer = nil
        reconnectTask?.cancel()
        _ = await worker.run { _ in true }
    }

    private var locksAtAll: Bool {
        !ProcessInfo.processInfo.arguments.contains("-uiTestsNoLock")
    }

    private func relockIfDue(away: TimeInterval) {
        guard locksAtAll, !isLocked else { return }
        let raw = UserDefaults.standard.object(forKey: RelockAfter.storageKey) as? Int
        let setting = raw.flatMap(RelockAfter.init(rawValue:)) ?? .default
        guard setting.locks(after: away) else { return }
        // Face ID needs the phone to have a passcode; a PIN does not.
        if pinState.hasPin || deviceCanAuthenticate() {
            isLocked = true
        }
    }

    /// Face ID, Touch ID or the passcode, for a Void with no PIN.
    func unlockWithDevice() async {
        guard isLocked, !pinState.hasPin else { return }
        guard deviceCanAuthenticate() else {
            isLocked = false
            return
        }
        let context = LAContext()
        let ok = (try? await context.evaluatePolicy(
            .deviceOwnerAuthentication, localizedReason: "Unlock Void")) ?? false
        if ok { isLocked = false }
    }

    /// A PIN typed at the lock screen. `true` if Void unlocked — or, for the
    /// duress PIN, was destroyed and is starting again empty, which looks the
    /// same from outside: the lock screen goes away.
    func enterPin(_ pin: String) async -> Bool {
        switch await checkPin(pin) {
        case .unlock:
            isLocked = false
            return true
        case .duress:
            // D-017: the key first — what makes it irreversible — then what
            // the process holds.
            KeyVault.destroy()
            _ = try? await worker.attempt { try $0.duressDestroy() }
            AppDirectories.eraseAfterDuress()
            onDuress?()
            return true
        case .wrong:
            return false
        }
    }

    // MARK: The app PIN and the duress PIN (D-047)

    @Published private(set) var pinState = VoidCore.PinState(hasPin: false, hasDuressPin: false)

    func loadPinState() async {
        pinState = await worker.run { $0.pinState }
    }

    /// Set the PIN, keeping or replacing the duress PIN. Returns whether it
    /// worked; the two PINs must differ.
    func setPin(_ pin: String, duress: String?) async -> Bool {
        do {
            try await worker.attempt { try $0.setPin(pin, duress: duress) }
            await loadPinState()
            return true
        } catch {
            lastError = "The duress PIN must be different from your PIN."
            return false
        }
    }

    func clearPin() {
        Task {
            _ = try? await worker.attempt { try $0.clearPin() }
            await loadPinState()
        }
    }

    /// Check a PIN typed at the lock screen. Off the core thread: it takes a
    /// second, and messages keep moving meanwhile.
    func checkPin(_ pin: String) async -> VoidCore.PinCheck {
        let core = worker.core
        return await Task.detached(priority: .userInitiated) { core.checkPin(pin) }.value
    }

    // MARK: The recovery file (D-047)

    /// Seal a recovery file under `passphrase` and write it to a temporary
    /// file for the share sheet; the caller deletes it when the sheet closes.
    func makeRecoveryFile(passphrase: String, includeMessages: Bool) async -> URL? {
        let core = worker.core
        let result = await Task.detached(priority: .userInitiated) {
            Result { try core.exportRecoveryFile(passphrase: passphrase, includeMessages: includeMessages) }
        }.value
        switch result {
        case .success(let data):
            let url = TempFiles.path(named: "Void recovery file.void")
            do {
                try data.write(to: url, options: [.atomic, .completeFileProtection])
                return url
            } catch {
                lastError = "The recovery file couldn't be written."
                return nil
            }
        case .failure(let error):
            lastError = error.localizedDescription
            return nil
        }
    }

    // MARK: Verification (FR-DISC-04, FR-DISC-05)

    func handleVerificationResult(fingerprint: Data, matched: Bool) {
        guard matched else {
            // See `mismatched`: the pause lasts for this session.
            mismatched.insert(fingerprint)
            if let index = conversations.firstIndex(where: { $0.id == fingerprint }) {
                conversations[index].trust = .keyChanged
            }
            return
        }
        mismatched.remove(fingerprint)
        Task {
            do {
                let contacts = try await worker.attempt { core -> [VoidCore.ContactSummary] in
                    try core.markVerified(fingerprint)
                    return core.contacts
                }
                applyContacts(contacts)
            } catch {
                lastError = error.localizedDescription
            }
        }
    }

    /// The user checked a changed code another way and chose to continue. Drops
    /// to "not verified", never straight to "verified".
    func acknowledgeKeyChange(fingerprint: Data) {
        mismatched.remove(fingerprint)
        Task {
            do {
                let contacts = try await worker.attempt { core -> [VoidCore.ContactSummary] in
                    if core.contacts.first(where: { $0.fingerprint == fingerprint })?.trust == .keyChanged {
                        try core.acknowledgeKeyChange(fingerprint)
                    }
                    return core.contacts
                }
                applyContacts(contacts)
            } catch {
                lastError = error.localizedDescription
            }
        }
    }

    // MARK: Calls (D-024, D-028)

    /// Ask for the disclosure before a call connects, in either direction.
    ///
    /// Gating both placing *and* answering is deliberate. The costs the
    /// disclosure names — that the other person learns you are online, and that
    /// a call's traffic shape is nothing like messaging's — land on whoever is
    /// on the call, not on whoever started it. Warning only the caller would
    /// leave the person who answers uninformed about their own exposure.
    func requestCall(to fingerprint: Data, video: Bool = false) {
        guard activeCall == nil else { return }
        pendingDisclosure = .placing(fingerprint, video: video)
    }

    /// Ask for the disclosure before answering. See `requestCall`.
    func requestAnswer() {
        Ringer.shared.stop()
        guard let call = activeCall, call.phase == .incoming else { return }
        pendingDisclosure = .answering(call.fingerprint, video: call.video)
    }

    /// Whether a video call may use the camera, decided when the user chose
    /// the call. A refusal means the call goes ahead with the camera off.
    private var cameraAllowed = false

    /// The user read the disclosure and chose to go ahead. The microphone — and
    /// for a video call, the camera — is asked for here, the moment they chose
    /// to talk, and not at launch.
    func confirmDisclosure() {
        guard let pending = pendingDisclosure else { return }
        pendingDisclosure = nil
        CallAudio.requestMicrophone { [weak self] granted in
            guard let self else { return }
            guard granted else {
                self.lastError = "Void needs the microphone for calls. You can allow it in Settings."
                if pending.isAnswering {
                    self.hangUp()
                }
                return
            }
            let go = { [weak self] (camera: Bool) in
                guard let self else { return }
                self.cameraAllowed = camera
                switch pending {
                case .placing(let fingerprint, let video): self.placeCall(to: fingerprint, video: video)
                case .answering: self.answerCall()
                }
            }
            if pending.isVideo {
                CallVideo.requestCamera { allowed in
                    if !allowed {
                        self.show(notice: "The camera is off. You can allow it in Settings.")
                    }
                    go(allowed)
                }
            } else {
                go(false)
            }
        }
    }

    /// The user read it and backed out. Declining an incoming call here is a
    /// decline, not a silent dismissal — the caller is told.
    func cancelDisclosure() {
        guard let pending = pendingDisclosure else { return }
        pendingDisclosure = nil
        if pending.isAnswering {
            hangUp()
        }
    }

    /// Start an outgoing call: publish a service, offer it, and wait on it.
    ///
    /// The service is published off the main thread because it talks to the
    /// network, and the offer is queued the moment the address exists — the
    /// descriptor finishes uploading while the offer travels.
    private func placeCall(to fingerprint: Data, video: Bool) {
        guard activeCall == nil else { return }
        guard let tor else {
            lastError = "Void isn't connected yet. Calls need the network."
            return
        }
        isCallMinimized = false
        activeCall = CallSession(
            fingerprint: fingerprint, callId: Data(), role: .caller, phase: .publishing, video: video)
        let worker = self.worker
        CoreThread.detach(name: "app.void.call-publish", qos: .userInitiated) { [weak self] in
            let host = CallHost(tor: tor, keyDirectory: AppDirectories.callKeys())
            Task { @MainActor in
                guard let self, self.activeCall?.fingerprint == fingerprint else { return }
                guard let host else {
                    self.endCall(reason: .failed, summary: "Couldn't set up a private connection for the call.")
                    return
                }
                self.callHost = host
                do {
                    let placed = try await worker.attempt {
                        try $0.placeCall(
                            to: fingerprint, address: host.address, port: VoidCore.callPort,
                            video: video, now: Clock.nowSeconds)
                    }
                    guard var call = self.activeCall, call.fingerprint == fingerprint else {
                        // Hung up while the offer was being queued. The hang-up
                        // reached the engine first and found no call, so
                        // withdraw the offer now, or they ring for nobody.
                        _ = try? await worker.attempt { try $0.endCall(with: fingerprint, reason: .hungUp) }
                        return
                    }
                    call.callId = placed.callId
                    call.phase = .ringing
                    self.activeCall = call
                    self.waitForCallee(host: host, placed: placed, fingerprint: fingerprint, video: video)
                } catch {
                    self.finishCall(summary: "Couldn't call them. \(error.localizedDescription)")
                }
            }
        }
    }

    /// Accept on our service from the moment the offer is queued, not once the
    /// relayed answer arrives (D-028): the callee dials the moment they
    /// answer, and their first authenticated frame is the answer.
    private func waitForCallee(
        host: CallHost, placed: (callId: Data, mediaSecret: Data), fingerprint: Data, video: Bool
    ) {
        CoreThread.detach(name: "app.void.call-accept", qos: .userInitiated) { [weak self] in
            let media = host.accept(mediaSecret: placed.mediaSecret, callId: placed.callId, video: video)
            Task { @MainActor in
                guard let self, self.activeCall?.callId == placed.callId else {
                    media?.close()
                    return
                }
                guard let media else {
                    // Nobody came within the answer window, or the network
                    // failed. A hang-up would already have cleared the call.
                    self.endCall(reason: .failed, summary: "The call couldn't connect.")
                    return
                }
                self.activeCall?.phase = .connecting
                self.startAudio(media, fingerprint: fingerprint, callId: placed.callId, role: .caller)
            }
        }
    }

    /// The callee side: answer, then dial the caller's service.
    private func answerCall() {
        Ringer.shared.stop()
        Notifier.shared.clearCall()
        guard var call = activeCall, call.phase == .incoming else { return }
        guard let tor else {
            endCall(reason: .failed, summary: "Void isn't connected, so it couldn't answer.")
            return
        }
        call.phase = .connecting
        activeCall = call
        let fingerprint = call.fingerprint
        Task { [weak self, worker] in
            do {
                let answered = try await worker.attempt { try $0.answerCall(from: fingerprint) }
                CoreThread.detach(name: "app.void.call-connect", qos: .userInitiated) { [weak self] in
                    let media = CallMedia.connect(
                        tor: tor,
                        address: answered.address,
                        port: answered.port,
                        mediaSecret: answered.mediaSecret,
                        callId: answered.callId,
                        video: answered.video
                    )
                    Task { @MainActor in
                        guard let self, self.activeCall?.callId == answered.callId else {
                            media?.close()
                            return
                        }
                        guard let media else {
                            self.endCall(reason: .failed, summary: "Couldn't connect to them.")
                            return
                        }
                        self.startAudio(media, fingerprint: fingerprint, callId: answered.callId, role: .callee)
                    }
                }
            } catch {
                self?.endCall(reason: .failed, summary: "Couldn't answer. \(error.localizedDescription)")
            }
        }
    }

    private func startAudio(_ media: CallMedia, fingerprint: Data, callId: Data, role: CallRole) {
        let audio: CallAudio
        do {
            audio = try CallAudio(media: media)
        } catch {
            media.close()
            endCall(reason: .failed, summary: "Audio couldn't start.")
            return
        }
        audio.onConnected = { [weak self] in
            Task { @MainActor in self?.mediaConnected(callId: callId, fingerprint: fingerprint, role: role) }
        }
        audio.onDropped = { [weak self] connectionClosed in
            Task { @MainActor in self?.mediaDropped(callId: callId, connectionClosed: connectionClosed) }
        }
        // Every call, voice too: a voice call gets pictures the moment either
        // end turns a camera on (D-041).
        audio.afterReceive = { [videoSlot] media in videoSlot.video?.drainRemote(from: media) }
        do {
            // A video call is held at arm's length: loudspeaker. A voice call
            // starts at the ear, with a button to change it.
            try audio.start(speaker: media.isVideo)
        } catch {
            audio.stop()
            endCall(reason: .failed, summary: "The microphone isn't available.")
            return
        }
        callAudio = audio
        callMedia = media
        sendingVideo = media.isVideo
        receivingVideo = media.isVideo
        canTurnOnVideo = media.isVideo
        if media.isVideo {
            let video = ensureVideo(media)
            video.start(cameraAllowed: cameraAllowed)
            isCameraOn = video.isCameraOn
        }
        watchCallStats()
    }

    /// The call's pictures, made the first time either end has video.
    private func ensureVideo(_ media: CallMedia) -> CallVideo {
        if let callVideo { return callVideo }
        let pictures = CallVideo(media: media)
        pictures.onRemoteState = { [weak self] state in self?.remoteVideo = state }
        pictures.onRemoteRotation = { [weak self] turns in self?.remoteRotation = turns }
        remoteVideo = RemoteVideoState()
        remoteRotation = 0
        videoSlot.video = pictures
        callVideo = pictures
        return pictures
    }

    /// Refresh the call's counts once a second while it runs.
    private func watchCallStats() {
        statsTask?.cancel()
        statsTask = Task { [weak self] in
            var ticks = 0
            while !Task.isCancelled {
                guard let self, let audio = self.callAudio else { return }
                if ticks % 2 == 0 {
                    self.callStats = audio.currentStats
                    if let video = self.callVideo {
                        self.videoStats = video.stats
                    }
                }
                ticks += 1
                // Host of a group video call: show the one speaking (D-053).
                if !self.extraLegs.isEmpty, let video = self.callVideo {
                    video.setSpeaker(audio.loudestLeg)
                }
                if ticks % 4 == 0, self.activeCall?.role == .caller {
                    let room = await self.worker.run { $0.callRoom }
                    if room != self.callRoom { self.callRoom = room }
                }
                if let media = self.callMedia {
                    let can = media.isVideo || media.peerCanSwitch
                    if can != self.canTurnOnVideo { self.canTurnOnVideo = can }
                    if media.receivesVideo, !self.receivingVideo {
                        self.remoteTurnedOnVideo(media)
                    }
                }
                try? await Task.sleep(nanoseconds: 500_000_000)
            }
        }
    }

    /// The other end turned its camera on in a voice call: show its picture.
    private func remoteTurnedOnVideo(_ media: CallMedia) {
        _ = ensureVideo(media)
        receivingVideo = true
        activeCall?.video = true
        if let call = activeCall {
            show(notice: "\(name(of: call.fingerprint)) turned on their camera.")
        }
    }

    /// Turn the camera on or off during a video call. The other end is told,
    /// and the stream stays the same size on the wire either way.
    func toggleCamera() {
        if activeCall?.group == true, !sendingVideo {
            show(notice: "Video can't be turned on during a group call.")
            return
        }
        if sendingVideo, let video = callVideo {
            video.setCamera(on: !video.isCameraOn)
            isCameraOn = video.isCameraOn
        } else if canTurnOnVideo {
            askingToTurnOnVideo = true
        } else {
            show(notice: "They need the latest Void to see video on this call.")
        }
    }

    /// Turn the camera on in a voice call, once the user has read what that
    /// costs (D-041): from then on this end's stream is video-sized.
    func turnOnVideo() {
        askingToTurnOnVideo = false
        CallVideo.requestCamera { [weak self] allowed in
            guard let self, let media = self.callMedia, self.activeCall?.phase == .active else { return }
            guard allowed else {
                self.show(notice: "Void needs the camera for video. You can allow it in Settings.")
                return
            }
            guard media.startSendingVideo() else {
                self.show(notice: "They need the latest Void to see video on this call.")
                return
            }
            let video = self.ensureVideo(media)
            video.start(cameraAllowed: true)
            self.isCameraOn = video.isCameraOn
            self.sendingVideo = true
            self.activeCall?.video = true
            // At arm's length now, as a video call starts.
            if !self.isSpeaker { self.isSpeaker = true }
        }
    }

    /// Switch between the front and back cameras.
    func flipCamera() {
        callVideo?.flipCamera()
        objectWillChange.send()
    }

    var isFrontCamera: Bool { callVideo?.isFrontCamera ?? true }

    /// The first authenticated frame arrived. For the caller that is the
    /// answer: the ring stops now, not a mailbox delay later.
    private func mediaConnected(callId: Data, fingerprint: Data, role: CallRole) {
        guard var call = activeCall, call.callId == callId else { return }
        call.phase = .active
        call.connectedAt = Date()
        activeCall = call
        if role == .caller {
            Task { _ = await worker.run { $0.markCallConnected(fingerprint) } }
        }
    }

    /// The media connection is over. A closed connection is almost always the
    /// other end hanging up — theirs reaches the relay seconds later — so it
    /// reads as one. A stall is what "dropped" means.
    private func mediaDropped(callId: Data, connectionClosed: Bool) {
        guard activeCall?.callId == callId else { return }
        if firstPersonLeft() { return }
        if connectionClosed {
            endCall(reason: .hungUp, summary: "Call ended.")
        } else {
            endCall(reason: .failed, summary: "The connection dropped.")
        }
    }

    private func handle(_ event: CallEvent) {
        switch event {
        case .incoming(let fingerprint, let callId, _, _, let video, let group):
            // The engine already answers a second offer "busy"; this is the
            // UI's own guard on the same rule.
            guard activeCall == nil else { break }
            isCallMinimized = false
            activeCall = CallSession(
                fingerprint: fingerprint, callId: callId, role: .callee, phase: .incoming, video: video,
                group: group)
            if UIApplication.shared.applicationState != .active || PushCenter.shared.isRinging {
                // Away from Void, or already rung by a push: the system's
                // call screen rings, on the lock screen too (D-052).
                let shown = NotificationContent.current == .generic ? nil : name(of: fingerprint)
                PushCenter.shared.reportIncoming(name: shown, video: video, callId: callId)
                if answerWhenOffered {
                    answerWhenOffered = false
                    requestAnswer()
                }
            } else {
                Ringer.shared.start()
            }
        case .answered(_, let callId):
            // Usually the callee's media got here first and the call is already
            // active; the relayed answer then changes nothing.
            guard var call = activeCall, call.callId == callId, call.phase == .ringing else { break }
            call.phase = .connecting
            activeCall = call
        case .ended(let fingerprint, let callId, let reason):
            if let leg = extraLegs[fingerprint], leg.callId == callId {
                dropLeg(fingerprint, endInEngine: false, notice: "\(name(of: fingerprint)) left the call.")
                break
            }
            guard activeCall?.callId == callId else { break }
            if firstPersonLeft() { break }
            finishCall(summary: Self.plainLanguage(for: reason))
        case .roster(_, let callId, let members):
            guard var call = activeCall, call.callId == callId else { break }
            call.group = true
            call.others = members.map { member in
                let known = knownName(member.fingerprint)
                let name = known ?? (member.name.isEmpty ? "Someone" : member.name)
                return CallParticipant(fingerprint: member.fingerprint, name: name, connected: true)
            }
            activeCall = call
        case .missed(let fingerprint, _):
            show(notice: "Missed call from \(name(of: fingerprint)).")
            if UIApplication.shared.applicationState != .active {
                Notifier.shared.missedCall(from: name(of: fingerprint), conversation: fingerprint)
            }
        }
    }

    /// Answered on the system's call screen. The call disclosure is still
    /// shown, in Void, before anything connects: answering there is how the
    /// user gets to it. If the offer has not been read yet — Void was closed
    /// when the push rang — it is shown once it has.
    private func answeredOnCallScreen() {
        if let call = activeCall, call.phase == .incoming {
            requestAnswer()
        } else if activeCall == nil {
            answerWhenOffered = true
        }
    }

    /// Declined or hung up on the system's call screen.
    private func endedOnCallScreen() {
        answerWhenOffered = false
        guard activeCall != nil else { return }
        hangUp()
    }

    /// Plain language, per FR-UI-03. No status codes shown to a person.
    private static func plainLanguage(for reason: CallEndReason) -> String {
        switch reason {
        case .hungUp: return "Call ended."
        case .declined: return "They declined."
        case .missed: return "No answer."
        case .failed: return "The connection didn't hold."
        case .busy: return "They're on another call."
        }
    }

    /// Hang up, decline, or cancel — the one button the call screens have.
    func hangUp() {
        guard let call = activeCall else { return }
        let reason: CallEndReason = call.phase == .incoming ? .declined : .hungUp
        endCall(reason: reason, summary: reason == .declined ? "Declined." : "Call ended.")
    }

    /// Tell the engine, then tear down. The engine clears its own call state
    /// whether or not the signal gets out.
    private func endCall(reason: CallEndReason, summary: String) {
        guard let call = activeCall else { return }
        let fingerprints = [call.fingerprint] + Array(extraLegs.keys)
        Task {
            for fingerprint in fingerprints {
                _ = try? await worker.attempt { try $0.endCall(with: fingerprint, reason: reason) }
            }
        }
        finishCall(summary: summary)
    }

    // MARK: Group calls (D-053)

    /// Whether the call screen offers adding someone: this end placed the
    /// call, it is connected, and there is room. A call that started as a
    /// voice call and turned video on (D-041) cannot become a group call.
    var canAddToCall: Bool {
        guard let call = activeCall, call.role == .caller, call.phase == .active else { return false }
        return callRoom > 0 && (call.video || !(sendingVideo || receivingVideo))
    }

    /// Contacts who could be added to the call now.
    var addableToCall: [ConversationSummary] {
        guard let call = activeCall else { return [] }
        let on = Set([call.fingerprint] + call.others.map(\.fingerprint))
        return conversations.filter { !$0.isGroup && !on.contains($0.id) }
    }

    /// Host: ring someone else into the call. Their leg gets its own onion
    /// service and media secret, like any call.
    func addToCall(_ fingerprint: Data) {
        showingAddToCall = false
        guard canAddToCall, let call = activeCall, extraLegs[fingerprint] == nil,
            fingerprint != call.fingerprint
        else { return }
        guard let tor else {
            lastError = "Void isn't connected yet. Calls need the network."
            return
        }
        activeCall?.group = true
        activeCall?.others.append(CallParticipant(fingerprint: fingerprint, name: name(of: fingerprint), connected: false))
        extraLegs[fingerprint] = ExtraLeg()
        let video = call.video
        let worker = self.worker
        CoreThread.detach(name: "app.void.call-publish", qos: .userInitiated) { [weak self] in
            let host = CallHost(tor: tor, keyDirectory: AppDirectories.callKeys())
            Task { @MainActor in
                guard let self, self.extraLegs[fingerprint] != nil else {
                    host?.cancel()
                    return
                }
                guard let host else {
                    self.dropLeg(fingerprint, endInEngine: false, notice: "Couldn't set up a connection to add them.")
                    return
                }
                self.extraLegs[fingerprint]?.host = host
                do {
                    let placed = try await worker.attempt {
                        try $0.addToCall(
                            fingerprint, address: host.address, port: VoidCore.callPort, now: Clock.nowSeconds)
                    }
                    guard self.extraLegs[fingerprint] != nil else {
                        _ = try? await worker.attempt { try $0.endCall(with: fingerprint, reason: .hungUp) }
                        return
                    }
                    self.extraLegs[fingerprint]?.callId = placed.callId
                    self.callRoom = await worker.run { $0.callRoom }
                    CoreThread.detach(name: "app.void.call-accept", qos: .userInitiated) { [weak self] in
                        let media = host.accept(mediaSecret: placed.mediaSecret, callId: placed.callId, video: video)
                        Task { @MainActor in self?.legConnected(fingerprint, media: media) }
                    }
                } catch VoidError.tooLarge {
                    self.dropLeg(fingerprint, endInEngine: false, notice: "The call is full.")
                } catch {
                    self.dropLeg(fingerprint, endInEngine: false, notice: "Couldn't add them. \(error.localizedDescription)")
                }
            }
        }
    }

    /// Host: someone added has dialled in. Their audio joins the mix.
    private func legConnected(_ fingerprint: Data, media: CallMedia?) {
        guard extraLegs[fingerprint] != nil, let audio = callAudio else {
            media?.close()
            return
        }
        guard let media else {
            dropLeg(fingerprint, endInEngine: true, notice: "\(name(of: fingerprint)) didn't answer.")
            return
        }
        extraLegs[fingerprint]?.media = media
        do {
            let id = try audio.addLeg(
                media,
                onConnected: { [weak self] in
                    Task { @MainActor in self?.legHeard(fingerprint) }
                },
                onDropped: { [weak self] _ in
                    Task { @MainActor in self?.legLeft(fingerprint) }
                })
            extraLegs[fingerprint]?.audioLeg = id
        } catch {
            dropLeg(fingerprint, endInEngine: true, notice: "Couldn't add them.")
            return
        }
        callVideo?.addLeg(media)
    }

    private func legHeard(_ fingerprint: Data) {
        guard extraLegs[fingerprint] != nil else { return }
        if let index = activeCall?.others.firstIndex(where: { $0.fingerprint == fingerprint }) {
            activeCall?.others[index].connected = true
        }
        Task { _ = await worker.run { $0.markCallConnected(fingerprint) } }
    }

    /// A leg's media ended: theirs, or the first person's if they were promoted.
    private func legLeft(_ fingerprint: Data) {
        if extraLegs[fingerprint] != nil {
            dropLeg(fingerprint, endInEngine: true, notice: "\(name(of: fingerprint)) left the call.")
        } else if activeCall?.fingerprint == fingerprint {
            if !firstPersonLeft() { endCall(reason: .hungUp, summary: "Call ended.") }
        }
    }

    /// Host: take someone off the call.
    private func dropLeg(_ fingerprint: Data, endInEngine: Bool, notice: String) {
        guard let leg = extraLegs.removeValue(forKey: fingerprint) else { return }
        if let id = leg.audioLeg { callAudio?.removeLeg(id) }
        if let media = leg.media {
            callVideo?.removeLeg(media)
            media.close()
        }
        leg.host?.cancel()
        activeCall?.others.removeAll { $0.fingerprint == fingerprint }
        if endInEngine {
            Task { _ = try? await worker.attempt { try $0.endCall(with: fingerprint, reason: .hungUp) } }
        }
        show(notice: notice)
        Task { self.callRoom = await worker.run { $0.callRoom } }
    }

    /// Host: the first person called has gone, but others are still on. The
    /// call goes on, with one of them in their place. False when there is
    /// nobody else, and the call is over.
    private func firstPersonLeft() -> Bool {
        guard var call = activeCall, call.role == .caller,
            let (next, leg) = extraLegs.first(where: { $0.value.media != nil })
        else { return false }
        let gone = call.fingerprint
        Task { _ = try? await worker.attempt { try $0.endCall(with: gone, reason: .hungUp) } }
        extraLegs.removeValue(forKey: next)
        callHost?.cancel()
        callHost = leg.host
        callMedia = leg.media
        call = CallSession(
            fingerprint: next, callId: leg.callId, role: .caller, phase: .active, video: call.video,
            connectedAt: call.connectedAt, group: true,
            others: call.others.filter { $0.fingerprint != next })
        activeCall = call
        show(notice: "\(name(of: gone)) left the call.")
        return true
    }

    /// Tear down local call state. Always safe to call twice.
    private func finishCall(summary: String) {
        statsTask?.cancel()
        statsTask = nil
        Ringer.shared.stop()
        Notifier.shared.clearCall()
        PushCenter.shared.endCall()
        answerWhenOffered = false
        videoSlot.video = nil
        callVideo?.stop()
        callVideo = nil
        callMedia = nil
        sendingVideo = false
        receivingVideo = false
        canTurnOnVideo = false
        isCallMinimized = false
        askingToTurnOnVideo = false
        isCameraOn = false
        callAudio?.stop()
        callAudio = nil
        callHost?.cancel()
        callHost = nil
        for leg in extraLegs.values {
            leg.host?.cancel()
            leg.media?.close()
        }
        extraLegs.removeAll()
        callRoom = 0
        showingAddToCall = false
        activeCall = nil
        show(notice: summary)
    }

    /// Whether the microphone is muted.
    ///
    /// Muting stops the microphone, not the emission: silence frames go out on
    /// the same cadence, so a muted call and a talking one are the same shape
    /// on the wire.
    var isMuted: Bool {
        get { callAudio?.isMuted ?? false }
        set {
            objectWillChange.send()
            callAudio?.isMuted = newValue
        }
    }

    /// Whether the call plays through the loudspeaker.
    var isSpeaker: Bool {
        get { callAudio?.isSpeaker ?? false }
        set {
            objectWillChange.send()
            callAudio?.isSpeaker = newValue
        }
    }
}

/// When the tick last reloaded conversations after a deposit, and whether one
/// is owed. Touched only on the core thread.
private final class SentRefresh: @unchecked Sendable {
    var pending = false
    var last = Date.distantPast
}

/// The ids of invitations whose upload progress the tick should report. Read
/// on the core queue, written on the main thread.
private final class WatchedInvites: @unchecked Sendable {
    private let lock = NSLock()
    private var set: Set<Data> = []

    var ids: Set<Data> {
        lock.lock()
        defer { lock.unlock() }
        return set
    }

    func insert(_ id: Data) {
        lock.lock()
        set.insert(id)
        lock.unlock()
    }

    func remove(_ id: Data) {
        lock.lock()
        set.remove(id)
        lock.unlock()
    }

    func removeAll() {
        lock.lock()
        set.removeAll()
        lock.unlock()
    }
}

/// A little time to finish something the user started — a file moving, a
/// message being sealed — if they leave the app partway through. iOS grants
/// about thirty seconds; when it says time is up, the work is let go and
/// picks up again on return, as a broken circuit would.
@MainActor
enum BackgroundWork {
    static func begin(_ name: String) -> UIBackgroundTaskIdentifier {
        var id = UIBackgroundTaskIdentifier.invalid
        id = UIApplication.shared.beginBackgroundTask(withName: name) {
            UIApplication.shared.endBackgroundTask(id)
            id = .invalid
        }
        return id
    }

    static func end(_ id: UIBackgroundTaskIdentifier) {
        guard id != .invalid else { return }
        UIApplication.shared.endBackgroundTask(id)
    }
}

/// The app's two tabs.
enum MainTab: Hashable {
    case chats
    case security
}

/// The call's pictures, where the receiving thread can find them: set on the
/// main thread when a camera first turns on, read after every frame.
final class VideoSlot: @unchecked Sendable {
    private let lock = NSLock()
    private var current: CallVideo?

    var video: CallVideo? {
        get { lock.withLock { current } }
        set { lock.withLock { current = newValue } }
    }
}
