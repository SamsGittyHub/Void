//  VoidCore.swift
//  The Swift side of the FFI boundary.
//
//  FR-UI-01 requires native Swift with no cross-platform runtime in the trusted
//  path. This file is the entire seam between SwiftUI and the Rust core: every
//  cryptographic operation, every protocol decision, and every piece of
//  security-critical text comes from `void-ffi`. Nothing below this line
//  reimplements anything.
//
//  ## Why the required text comes from Rust
//
//  PRD §7.4.1, FR-UI-04, FR-REC-01 and FR-REC-03 all specify wording the user
//  must see. Those strings live in the Rust core and are fetched through the FFI
//  rather than being retyped here, because a copy in Swift and another in Kotlin
//  is two chances for someone to soften "this cannot be undone" into "this
//  cannot easily be undone". `VoidText` below is the only way the UI gets them.
//
//  ## Threads
//
//  Every engine call can block: the engine holds its lock for a whole tick,
//  and a tick can wait on the network. So nothing here may be called from the
//  main thread. `CoreQueue` is how the app calls in.

import Foundation

// MARK: - Byte buffer bridging

/// Wraps a `VoidBytes` returned by the core and frees it exactly once.
///
/// Every buffer the core hands us must go back to `void_free_bytes`. Doing that
/// in `deinit` rather than at each call site means there is no path where an
/// early return leaks.
final class CoreBuffer {
    private var bytes: VoidBytes

    init(_ bytes: VoidBytes) {
        self.bytes = bytes
    }

    var array: [UInt8] {
        guard let data = bytes.data, bytes.len > 0 else { return [] }
        return Array(UnsafeBufferPointer(start: data, count: Int(bytes.len)))
    }

    var string: String {
        String(decoding: array, as: UTF8.self)
    }

    deinit {
        void_free_bytes(bytes)
    }
}

/// Reads the fixed-layout encodings `void-ffi` documents on each function.
///
/// Every read is bounds-checked and returns `nil` past the end, so a short or
/// malformed buffer stops parsing instead of trapping. This is the most
/// attacker-adjacent parsing on this side of the boundary: dropping the tail
/// is always safe, and a crash is not.
struct ByteReader {
    private let bytes: [UInt8]
    private var position = 0

    init(_ bytes: [UInt8]) {
        self.bytes = bytes
    }

    var isAtEnd: Bool { position >= bytes.count }

    mutating func u8() -> UInt8? {
        guard position < bytes.count else { return nil }
        defer { position += 1 }
        return bytes[position]
    }

    // Folded rather than indexed: a slice keeps its parent's indices, so
    // `raw[0]` would read the wrong byte, or trap, anywhere past the start.
    mutating func u16() -> UInt16? {
        guard let raw = take(2) else { return nil }
        return raw.reversed().reduce(0) { $0 << 8 | UInt16($1) }
    }

    mutating func u32() -> UInt32? {
        guard let raw = take(4) else { return nil }
        return raw.reversed().reduce(0) { $0 << 8 | UInt32($1) }
    }

    mutating func u64() -> UInt64? {
        guard let raw = take(8) else { return nil }
        return raw.reversed().reduce(0) { $0 << 8 | UInt64($1) }
    }

    mutating func data(_ count: Int) -> Data? {
        take(count).map { Data($0) }
    }

    mutating func string(_ count: Int) -> String? {
        take(count).map { String(decoding: $0, as: UTF8.self) }
    }

    private mutating func take(_ count: Int) -> ArraySlice<UInt8>? {
        guard count >= 0, count <= bytes.count - position else { return nil }
        defer { position += count }
        return bytes[position..<position + count]
    }
}

// MARK: - Errors

enum VoidError: Error, LocalizedError, Equatable {
    case badArgument
    case failed
    case offline
    case keyChanged
    case locked
    case internalError
    case expired
    case alreadyConnected
    case ownInvite
    case wrongRelay
    case tooLarge
    case cancelled
    case notInGroup
    case blocked
    case badPassphrase

    init(_ status: VoidStatus) {
        switch status.rawValue {
        case 1: self = .badArgument
        case 3: self = .offline
        case 4: self = .keyChanged
        case 5: self = .locked
        case 6: self = .internalError
        case 7: self = .expired
        case 8: self = .alreadyConnected
        case 9: self = .ownInvite
        case 10: self = .wrongRelay
        case 11: self = .tooLarge
        case 12: self = .cancelled
        case 13: self = .notInGroup
        case 14: self = .blocked
        case 15: self = .badPassphrase
        default: self = .failed
        }
    }

    /// Plain language, per FR-UI-03. No jargon, and no reassurance we cannot
    /// back up.
    var errorDescription: String? {
        switch self {
        case .offline:
            return "Void can't reach the network right now. Your message is saved on this "
                + "device and will send when it can. It has not been sent any other way."
        case .keyChanged:
            return "This contact's security code changed. Messaging is paused until you check "
                + "with them through another channel."
        case .locked:
            return "Void is locked."
        case .expired:
            return "This invitation has expired. Ask them for a new one."
        case .alreadyConnected:
            return "You're already connected with this person."
        case .ownInvite:
            return "That's your own invitation. Send it to the person you want to talk to."
        case .wrongRelay:
            return "This invitation uses a different Void server from this app, so it can't be "
                + "opened here."
        case .tooLarge:
            let limit = ByteCountFormatter.string(
                fromByteCount: Int64(VoidCore.maxAttachmentBytes), countStyle: .file)
            return "That file is too big to send. Void sends files up to \(limit)."
        case .cancelled:
            return "Cancelled."
        case .notInGroup:
            return "You're not in this group any more, or only the person who made it can do that."
        case .blocked:
            return "You blocked this person. Unblock them in Security first."
        case .badPassphrase:
            return "That passphrase doesn't open this file, or the file is damaged."
        case .badArgument, .failed, .internalError:
            return "Something went wrong. Nothing was sent."
        }
    }
}

private let statusOk = VoidStatus(rawValue: 0)

/// Throw unless `status` is `Ok`.
private func check(_ status: VoidStatus) throws {
    guard status == statusOk else { throw VoidError(status) }
}

// MARK: - Security-critical text

/// The strings the PRD requires the user to see, fetched from the core.
///
/// Deliberately not `String` constants in Swift. See the file header.
enum VoidText {
    /// PRD §7.4.1's required duress disclosure.
    static var duressDisclosure: String { CoreBuffer(void_text_duress_disclosure()).string }
    /// FR-UI-04's confirmation phrase.
    static var duressConfirmation: String { CoreBuffer(void_text_duress_confirmation()).string }
    /// FR-REC-01's device-loss warning.
    static var deviceLossWarning: String { CoreBuffer(void_text_device_loss_warning()).string }
    /// FR-REC-03's export storage warning.
    static var exportStorageWarning: String { CoreBuffer(void_text_export_storage_warning()).string }
}

// MARK: - Key storage backing

/// What is actually protecting the keys on this device (NFR-COMP-02).
enum VaultBacking {
    case secureEnclave
    case software

    fileprivate var raw: VoidVaultBacking {
        switch self {
        case .secureEnclave: return VoidVaultBacking(rawValue: 0)
        case .software: return VoidVaultBacking(rawValue: 3)
        }
    }

    /// Plain-language description, from the core.
    var userDescription: String {
        CoreBuffer(void_vault_backing_description(raw)).string
    }

    var isHardwareBacked: Bool { self != .software }
}

// MARK: - Tor

/// A bootstrapped Arti client. Frees it exactly once.
///
/// An engine attached through `VoidCore.attachTor` keeps a reference to this,
/// so the Tor client always outlives the transport built from it — the order
/// `void_tor_free`'s contract requires.
final class TorClient: @unchecked Sendable {
    let handle: OpaquePointer

    /// Bootstrap Arti. **Blocks**, commonly for tens of seconds; never call it
    /// on the main thread.
    ///
    /// FR-TRANS-05: failure here is not partial success. Either this returns
    /// and the app has a way to reach the network, or it throws and every send
    /// stays queued — there is no third state and no fallback path.
    init(stateDirectory: URL, cacheDirectory: URL) throws {
        var out: OpaquePointer?
        let status = stateDirectory.path.withCString { state in
            cacheDirectory.path.withCString { cache in
                void_tor_bootstrap(state, cache, &out)
            }
        }
        try check(status)
        guard let out else { throw VoidError.offline }
        handle = out
    }

    deinit {
        void_tor_free(handle)
    }
}

// MARK: - The core handle

/// The engine.
///
/// `@unchecked Sendable` because the Rust side guards its state with a mutex;
/// the one mutable property here is guarded by `lock`.
final class VoidCore: @unchecked Sendable {
    // Internal rather than private: `VoidCall.swift` extends this type with
    // the call surface and needs the same handle. Still not public — nothing
    // outside this module ever sees a raw pointer.
    let handle: OpaquePointer

    private let lock = NSLock()
    private var attachedTor: TorClient?

    /// An engine with a fresh identity, held in memory only. For tests: the app
    /// opens its persistent one with `init(dataDirectory:kek:backing:nowMs:)`.
    init() throws {
        var raw: OpaquePointer?
        try check(void_engine_new(&raw))
        guard let raw else { throw VoidError.failed }
        handle = raw
    }

    /// Open this device's engine: restore it if it has run here before,
    /// otherwise create it with a freshly generated identity (D-026).
    ///
    /// `kek` is the key-encryption key `KeyVault` released for this launch. It
    /// is overwritten with zeros before this returns, and the core zeroizes
    /// every copy it made. Throws `.locked` if the key does not open the
    /// existing database; nothing is replaced in that case.
    init(dataDirectory: URL, kek: inout [UInt8], backing: VaultBacking, nowMs: UInt64) throws {
        defer {
            for i in kek.indices { kek[i] = 0 }
        }
        guard kek.count == 32 else { throw VoidError.badArgument }
        var raw: OpaquePointer?
        let status = dataDirectory.path.withCString { dir in
            kek.withUnsafeBufferPointer { key in
                void_engine_open(dir, key.baseAddress, backing.raw, nowMs, &raw)
            }
        }
        try check(status)
        guard let raw else { throw VoidError.failed }
        handle = raw
    }

    deinit {
        // The engine's transport may be built from the Tor client, so the
        // engine goes first; `attachedTor` is released after this body.
        void_engine_free(handle)
    }

    /// Open a circuit to the relay and make it this engine's transport.
    /// `onionAddress` is the relay's pinned identity (FR-TRANS-04) and is used
    /// for nothing else. Blocks on the network.
    func attachTor(_ tor: TorClient, onionAddress: String, port: UInt16) throws {
        let status = onionAddress.withCString { addr in
            void_engine_attach_tor(handle, tor.handle, addr, port)
        }
        try check(status)
        lock.lock()
        attachedTor = tor
        lock.unlock()
    }

    /// The protocol this build speaks, for the about screen.
    static var protocolIdentifier: String {
        String(cString: void_protocol_id())
    }

    static var protocolVersion: UInt16 { void_protocol_version() }

    /// The fixed record size (FR-MSG-02), shown on the about screen so a
    /// curious user can check it against the published specification.
    static var recordSize: Int { Int(void_record_size()) }

    // MARK: Identity

    /// The local security code as pronounceable syllables (FR-ID-03).
    var fingerprintWords: String {
        CoreBuffer(void_fingerprint_words(handle)).string
    }

    /// The local security code as decimal groups, for reading aloud.
    var fingerprintNumbers: String {
        CoreBuffer(void_fingerprint_numbers(handle)).string
    }

    /// Compare a code the user typed or heard against `expected` (FR-DISC-04).
    ///
    /// Constant-time and formatting-tolerant on the Rust side. A comparison
    /// that failed on whitespace would train users to ignore mismatches, which
    /// is the opposite of what verification is for.
    static func fingerprintMatches(expected: Data, input: String) -> Bool {
        let inputBytes = Array(input.utf8)
        return expected.withUnsafeBytes { exp -> Bool in
            inputBytes.withUnsafeBufferPointer { inp -> Bool in
                void_fingerprint_matches(
                    exp.bindMemory(to: UInt8.self).baseAddress,
                    UInt(exp.count),
                    inp.baseAddress,
                    UInt(inp.count)
                ) == 1
            }
        }
    }

    /// Render an arbitrary contact's fingerprint as proquint words — the
    /// engine's own is `fingerprintWords`; this is for someone else's, kept
    /// as raw bytes from `contacts` and the contact events.
    static func fingerprintWords(for fingerprint: Data) -> String {
        fingerprint.withUnsafeBytes { buf -> String in
            CoreBuffer(
                void_fingerprint_render_words(buf.bindMemory(to: UInt8.self).baseAddress)
            ).string
        }
    }

    // MARK: Invitations (FR-DISC-01, FR-DISC-02)

    /// Make an invitation and return its short `void://i/` link — one QR code —
    /// and the id that names it in `takeContactEvents`.
    ///
    /// The engine parks the invitation on `relay` through its outbox and
    /// watches for its acceptance on its own schedule; there is nothing to poll.
    /// `myLabel` travels inside the encrypted invitation and is shown to
    /// whoever opens it. `contactLabel` never leaves this device: it becomes
    /// the name of whoever accepts. Any number can be outstanding.
    func createInvite(
        relay: String, myLabel: String, contactLabel: String, now: UInt64, ttlSeconds: UInt64
    ) throws -> (link: String, id: Data) {
        let relayBytes = Array(relay.utf8)
        let mine = Array(myLabel.utf8)
        let theirs = Array(contactLabel.utf8)
        var link = VoidBytes()
        var id = [UInt8](repeating: 0, count: 16)
        let status = relayBytes.withUnsafeBufferPointer { r in
            mine.withUnsafeBufferPointer { m in
                theirs.withUnsafeBufferPointer { t in
                    void_engine_create_invite(
                        handle,
                        r.baseAddress, UInt(r.count),
                        m.baseAddress, UInt(m.count),
                        t.baseAddress, UInt(t.count),
                        now, ttlSeconds,
                        &link, &id
                    )
                }
            }
        }
        let linkBuffer = CoreBuffer(link)
        try check(status)
        return (linkBuffer.string, Data(id))
    }

    /// Withdraw an invitation. A handshake sent against it is never answered.
    @discardableResult
    func cancelInvite(_ id: Data) -> Bool {
        id.withUnsafeBytes { void_engine_cancel_invite(handle, $0.bindMemory(to: UInt8.self).baseAddress) }
            == statusOk
    }

    /// How many of an outstanding invitation's records still have to reach the
    /// relay before whoever opens it can collect it; `nil` once it has been
    /// accepted, has expired, or was cancelled.
    func inviteUploadRemaining(_ id: Data) -> Int? {
        let remaining = id.withUnsafeBytes {
            void_engine_invite_status(handle, $0.bindMemory(to: UInt8.self).baseAddress)
        }
        return remaining < 0 ? nil : Int(remaining)
    }

    /// Open an invitation someone gave the user — scanned or pasted — and start
    /// collecting it. Returns the id its `inviteReady` or `inviteFailed` event
    /// will carry. Nothing about the contact list changes yet.
    func openInvite(link: String, now: UInt64) throws -> Data {
        var id = [UInt8](repeating: 0, count: 16)
        let status = link.withCString { void_engine_open_invite(handle, $0, now, &id) }
        try check(status)
        return Data(id)
    }

    /// Connect using an invitation reported ready. `localName` may be empty to
    /// keep the name the invitation carried; `firstMessage` may be empty to
    /// connect without saying anything yet. Returns the new contact's
    /// fingerprint.
    func confirmInvite(fetchId: Data, localName: String, firstMessage: String, now: UInt64) throws
        -> Data
    {
        var fingerprint = [UInt8](repeating: 0, count: 32)
        let status = fetchId.withUnsafeBytes { id in
            localName.withCString { name in
                firstMessage.withCString { message in
                    void_engine_confirm_invite(
                        handle, id.bindMemory(to: UInt8.self).baseAddress, name, message, now,
                        &fingerprint
                    )
                }
            }
        }
        try check(status)
        return Data(fingerprint)
    }

    /// `confirmInvite` for someone who is already a contact, once the user has
    /// said to connect again. The session it replaces is kept until both ends
    /// agree (D-038), so doing this by mistake costs nothing. An empty
    /// `localName` keeps the name they already have.
    func confirmInviteAgain(fetchId: Data, localName: String, firstMessage: String, now: UInt64)
        throws -> Data
    {
        var fingerprint = [UInt8](repeating: 0, count: 32)
        let status = fetchId.withUnsafeBytes { id in
            localName.withCString { name in
                firstMessage.withCString { message in
                    void_engine_confirm_invite_again(
                        handle, id.bindMemory(to: UInt8.self).baseAddress, name, message, now,
                        &fingerprint
                    )
                }
            }
        }
        try check(status)
        return Data(fingerprint)
    }

    /// How many records still wait to go out to one contact: right after
    /// connecting with their invitation, the handshake leaving this phone.
    func pendingRecords(for fingerprint: Data) -> Int {
        let count = fingerprint.withUnsafeBytes {
            void_engine_pending_records(handle, $0.bindMemory(to: UInt8.self).baseAddress)
        }
        return max(0, Int(count))
    }

    /// Whether anything from this contact has arrived on the session the user
    /// sends on — for someone who connected with the contact's invitation,
    /// that the contact has accepted it.
    func heardFrom(_ fingerprint: Data) -> Bool {
        fingerprint.withUnsafeBytes {
            void_engine_heard_from(handle, $0.bindMemory(to: UInt8.self).baseAddress)
        } == 1
    }

    /// Stop waiting for an invitation the user opened. What was collected of
    /// it is kept, so opening the same link again resumes.
    func cancelFetch(_ id: Data) {
        _ = id.withUnsafeBytes { void_engine_cancel_fetch(handle, $0.bindMemory(to: UInt8.self).baseAddress) }
    }

    /// Everything that happened to contacts and invitations since the last
    /// drain. Layout is documented on `void_engine_take_contact_events`.
    func takeContactEvents() -> [ContactEvent] {
        var reader = ByteReader(CoreBuffer(void_engine_take_contact_events(handle)).array)
        var events: [ContactEvent] = []
        while !reader.isAtEnd {
            guard let kind = reader.u8(),
                let id = reader.data(16),
                let fingerprint = reader.data(32),
                let nameLength = reader.u16(),
                let name = reader.string(Int(nameLength)),
                let messageLength = reader.u32(),
                let message = reader.string(Int(messageLength))
            else { break }
            switch kind {
            case 1:
                events.append(
                    .added(inviteId: id, fingerprint: fingerprint, name: name, firstMessage: message)
                )
            case 2: events.append(.inviteExpired(inviteId: id))
            case 3: events.append(.inviteReady(fetchId: id, fingerprint: fingerprint, inviterName: name))
            case 4: events.append(.inviteFailed(fetchId: id, reason: .expired))
            case 5: events.append(.inviteFailed(fetchId: id, reason: .invalid))
            case 6: events.append(.inviteFailed(fetchId: id, reason: .timedOut))
            case 7: events.append(.confirmed(fingerprint: fingerprint))
            case 8: events.append(.changed(fingerprint: fingerprint))
            case 9: events.append(.historyChanged)
            default: return events
            }
        }
        return events
    }

    /// The name the user puts on invitations they make. Stored in the
    /// encrypted database, not in `UserDefaults`.
    var inviteName: String {
        CoreBuffer(void_engine_invite_name(handle)).string
    }

    func setInviteName(_ name: String) throws {
        try check(name.withCString { void_engine_set_invite_name(handle, $0) })
    }

    // MARK: Settings

    /// Whether the user has been through the "what Void does and does not
    /// protect" screen on this device (FR-UI-05). Persisted, so onboarding is
    /// not repeated at every launch.
    var protectionAcknowledged: Bool {
        void_engine_protection_acknowledged(handle)
    }

    func acknowledgeProtection() throws {
        try check(void_engine_acknowledge_protection(handle))
    }

    // MARK: Sending and receiving

    /// Queue a message. Transmission happens on the scheduler's own timing
    /// (FR-MSG-06) via `tick`, not immediately.
    @discardableResult
    func send(to fingerprint: Data, text: String, now: UInt64) throws -> UInt64 {
        var messageId: UInt64 = 0
        let status = fingerprint.withUnsafeBytes { fp in
            text.withCString { textC in
                void_engine_send(
                    handle, fp.bindMemory(to: UInt8.self).baseAddress, textC, now, &messageId
                )
            }
        }
        try check(status)
        return messageId
    }

    /// What one `tick` did, and any messages it collected.
    enum TickResult: Equatable {
        case waiting
        case sentPadding
        case deposited
        case refused
        case retrieved([ReceivedMessage])
        case offline
    }

    struct ReceivedMessage: Equatable {
        let fingerprint: Data
        let text: String
    }

    /// Advance the scheduler by one tick (FR-MSG-06). Call on a repeating
    /// timer; every call takes the same observable time regardless of
    /// whether it carries real traffic.
    func tick(nowMs: UInt64) -> TickResult {
        var outcome = VoidTickOutcome(rawValue: 0)
        var messages = VoidBytes()
        let status = void_engine_tick(handle, nowMs, &outcome, &messages)
        let buffer = CoreBuffer(messages)
        guard status == statusOk else { return .offline }
        switch outcome.rawValue {
        case 0: return .waiting
        case 1: return .sentPadding
        case 2: return .deposited
        case 3: return .refused
        case 4:
            var reader = ByteReader(buffer.array)
            var out: [ReceivedMessage] = []
            while !reader.isAtEnd {
                guard let fingerprint = reader.data(32),
                    let length = reader.u32(),
                    let text = reader.string(Int(length))
                else { break }
                out.append(ReceivedMessage(fingerprint: fingerprint, text: text))
            }
            return .retrieved(out)
        default: return .offline
        }
    }

    /// The stored history with one contact, oldest first — what a conversation
    /// shows after a restart. Layout is documented on `void_engine_messages`.
    func messages(with fingerprint: Data) -> [StoredMessage] {
        let bytes = fingerprint.withUnsafeBytes {
            void_engine_messages(handle, $0.bindMemory(to: UInt8.self).baseAddress)
        }
        return Self.parseMessages(CoreBuffer(bytes).array)
    }

    /// Parse `void_engine_messages`'s layout. Stops at the first thing that
    /// does not parse rather than trapping: dropping a tail is safe.
    static func parseMessages(_ bytes: [UInt8]) -> [StoredMessage] {
        var reader = ByteReader(bytes)
        var out: [StoredMessage] = []
        while !reader.isAtEnd {
            guard let id = reader.u64(),
                let direction = reader.u8(),
                let delivery = reader.u8(),
                let timestamp = reader.u64(),
                let length = reader.u32(),
                let text = reader.string(Int(length)),
                let kind = reader.u8()
            else { break }
            var attachment: AttachmentInfo?
            var author: MessageAuthor?
            var isNotice = false
            if kind == 1 {
                guard let fileId = reader.data(16),
                    let size = reader.u64(),
                    let width = reader.u16(),
                    let height = reader.u16(),
                    let nameLength = reader.u16(),
                    let name = reader.string(Int(nameLength)),
                    let mimeLength = reader.u16(),
                    let mime = reader.string(Int(mimeLength)),
                    let local = reader.u8()
                else { break }
                attachment = AttachmentInfo(
                    id: fileId, size: size, width: Int(width), height: Int(height),
                    name: name, mime: mime, isLocal: local == 1)
            } else if kind != 0 {
                break
            }
            guard let group = reader.u8() else { break }
            switch group {
            case 0: break
            case 1: isNotice = true
            case 2:
                guard let fingerprint = reader.data(32),
                    let nameLength = reader.u16(),
                    let name = reader.string(Int(nameLength))
                else { return out }
                author = MessageAuthor(fingerprint: fingerprint, name: name)
            default: return out
            }
            out.append(
                StoredMessage(
                    id: id,
                    isOutgoing: direction == 1,
                    delivery: DeliveryState(code: delivery),
                    timestamp: Date(timeIntervalSince1970: TimeInterval(timestamp)),
                    text: text,
                    attachment: attachment,
                    author: author,
                    isNotice: isNotice
                )
            )
        }
        return out
    }

    // MARK: Contacts

    struct ContactSummary: Equatable {
        let fingerprint: Data
        let trust: TrustState
        let name: String
        /// The conversation's disappearing-message timer (D-047).
        var timer: DisappearingTimer = .off
        /// Restored from a recovery file and not reconnected yet: nothing
        /// can be sent until one of you shares a new invitation (D-047).
        var needsReconnecting = false
    }

    /// The contact list, for the conversation list screen.
    var contacts: [ContactSummary] {
        var reader = ByteReader(CoreBuffer(void_engine_contacts(handle)).array)
        var out: [ContactSummary] = []
        while !reader.isAtEnd {
            guard let fingerprint = reader.data(32),
                let trust = reader.u8(),
                let nameLength = reader.u16(),
                let name = reader.string(Int(nameLength)),
                let timer = reader.u8(),
                let flags = reader.u8()
            else { break }
            let state: TrustState =
                switch trust {
                case 1: .verified
                case 2: .keyChanged
                default: .unverified
                }
            out.append(
                ContactSummary(
                    fingerprint: fingerprint, trust: state, name: name,
                    timer: DisappearingTimer(rawValue: timer) ?? .off,
                    needsReconnecting: flags & 1 != 0))
        }
        return out
    }

    // MARK: Groups (D-035)

    /// The groups this device knows, those the user left included. Layout
    /// is documented on `void_engine_groups`.
    var groups: [GroupSummary] {
        var reader = ByteReader(CoreBuffer(void_engine_groups(handle)).array)
        var out: [GroupSummary] = []
        while !reader.isAtEnd {
            guard let id = reader.data(32),
                let flags = reader.u8(),
                let nameLength = reader.u16(),
                let name = reader.string(Int(nameLength)),
                let count = reader.u8()
            else { break }
            var members: [GroupMember] = []
            for _ in 0..<count {
                guard let fingerprint = reader.data(32),
                    let contact = reader.u8(),
                    let memberNameLength = reader.u16(),
                    let memberName = reader.string(Int(memberNameLength))
                else { return out }
                members.append(
                    GroupMember(fingerprint: fingerprint, name: memberName, isContact: contact == 1))
            }
            out.append(
                GroupSummary(
                    id: id, name: name, isActive: flags & 1 != 0, isAdmin: flags & 2 != 0,
                    members: members))
        }
        return out
    }

    /// Make a group of the user and `members`, all contacts. Returns its id,
    /// which is then used everywhere a contact's fingerprint would be.
    func createGroup(name: String, members: [Data], now: UInt64) throws -> Data {
        var id = Data(count: 32)
        let packed = members.reduce(Data(), +)
        let status = name.withCString { nameC in
            packed.withUnsafeBytes { m in
                id.withUnsafeMutableBytes { out in
                    void_engine_create_group(
                        handle, nameC, m.bindMemory(to: UInt8.self).baseAddress, UInt(members.count), now,
                        out.bindMemory(to: UInt8.self).baseAddress)
                }
            }
        }
        try check(status)
        return id
    }

    /// Set who is in a group the user made: everyone but the user.
    func setGroupMembers(_ id: Data, members: [Data], now: UInt64) throws {
        let packed = members.reduce(Data(), +)
        try check(
            id.withUnsafeBytes { g in
                packed.withUnsafeBytes { m in
                    void_engine_set_group_members(
                        handle, g.bindMemory(to: UInt8.self).baseAddress,
                        m.bindMemory(to: UInt8.self).baseAddress, UInt(members.count), now)
                }
            })
    }

    func renameGroup(_ id: Data, to name: String, now: UInt64) throws {
        try check(
            id.withUnsafeBytes { g in
                name.withCString {
                    void_engine_rename_group(handle, g.bindMemory(to: UInt8.self).baseAddress, $0, now)
                }
            })
    }

    func leaveGroup(_ id: Data, now: UInt64) throws {
        try check(
            id.withUnsafeBytes {
                void_engine_leave_group(handle, $0.bindMemory(to: UInt8.self).baseAddress, now)
            })
    }

    func markVerified(_ fingerprint: Data) throws {
        try check(
            fingerprint.withUnsafeBytes {
                void_engine_mark_verified(handle, $0.bindMemory(to: UInt8.self).baseAddress)
            })
    }

    func acknowledgeKeyChange(_ fingerprint: Data) throws {
        try check(
            fingerprint.withUnsafeBytes {
                void_engine_acknowledge_key_change(handle, $0.bindMemory(to: UInt8.self).baseAddress)
            })
    }

    func revokeContact(_ fingerprint: Data) throws {
        try check(
            fingerprint.withUnsafeBytes {
                void_engine_revoke_contact(handle, $0.bindMemory(to: UInt8.self).baseAddress)
            })
    }

    /// Change the name this device shows for a contact. Never transmitted.
    func renameContact(_ fingerprint: Data, to name: String) throws {
        try check(
            fingerprint.withUnsafeBytes { fp in
                name.withCString { void_engine_rename_contact(handle, fp.bindMemory(to: UInt8.self).baseAddress, $0) }
            })
    }

    // MARK: Removing and blocking (D-047)

    /// Remove a contact; with `deleteHistory`, every message with them too.
    /// They are not told.
    func removeContact(_ fingerprint: Data, deleteHistory: Bool) throws {
        try check(
            fingerprint.withUnsafeBytes {
                void_engine_remove_contact(handle, $0.bindMemory(to: UInt8.self).baseAddress, deleteHistory)
            })
    }

    /// Remove a contact and refuse any connection from them from now on.
    func blockContact(_ fingerprint: Data, deleteHistory: Bool, now: UInt64) throws {
        try check(
            fingerprint.withUnsafeBytes {
                void_engine_block_contact(
                    handle, $0.bindMemory(to: UInt8.self).baseAddress, deleteHistory, now)
            })
    }

    func unblockContact(_ fingerprint: Data) throws {
        try check(
            fingerprint.withUnsafeBytes {
                void_engine_unblock_contact(handle, $0.bindMemory(to: UInt8.self).baseAddress)
            })
    }

    struct BlockedContact: Equatable, Identifiable {
        let fingerprint: Data
        let name: String
        let blockedAt: Date
        var id: Data { fingerprint }
    }

    var blockedContacts: [BlockedContact] {
        var reader = ByteReader(CoreBuffer(void_engine_blocked_contacts(handle)).array)
        var out: [BlockedContact] = []
        while !reader.isAtEnd {
            guard let fingerprint = reader.data(32),
                let at = reader.u64(),
                let nameLength = reader.u16(),
                let name = reader.string(Int(nameLength))
            else { break }
            out.append(
                BlockedContact(
                    fingerprint: fingerprint, name: name,
                    blockedAt: Date(timeIntervalSince1970: TimeInterval(at))))
        }
        return out
    }

    // MARK: How long messages are kept (D-047)

    var retention: RetentionPolicy {
        RetentionPolicy(code: void_engine_retention(handle)) ?? .thirtyDays
    }

    func setRetention(_ policy: RetentionPolicy, now: UInt64) throws {
        try check(void_engine_set_retention(handle, policy.code, now))
    }

    // MARK: Receipts (D-051)

    /// Mark everything received from `fingerprint` read; sends a read
    /// receipt if allowed. Returns how many messages changed.
    @discardableResult
    func markRead(_ fingerprint: Data) -> Int {
        Int(fingerprint.withUnsafeBytes {
            void_engine_mark_read(handle, $0.bindMemory(to: UInt8.self).baseAddress)
        })
    }

    var readReceipts: Bool { void_engine_read_receipts(handle) }

    func setReadReceipts(_ on: Bool) throws {
        try check(void_engine_set_read_receipts(handle, on))
    }

    /// This phone's push tokens (D-052). An empty `alert` turns pushes off.
    func setPushTokens(alert: Data, voip: Data, production: Bool) throws {
        try check(
            alert.withUnsafeBytes { a in
                voip.withUnsafeBytes { v in
                    void_engine_set_push_tokens(
                        handle, a.bindMemory(to: UInt8.self).baseAddress, UInt(a.count),
                        v.bindMemory(to: UInt8.self).baseAddress, UInt(v.count), production)
                }
            })
    }

    /// Whether the relay has this phone's current push registration.
    var pushRegistered: Bool { void_engine_push_registered(handle) }

    func setDisappearingTimer(_ timer: DisappearingTimer, for fingerprint: Data, now: UInt64) throws {
        try check(
            fingerprint.withUnsafeBytes {
                void_engine_set_disappearing_timer(
                    handle, $0.bindMemory(to: UInt8.self).baseAddress, timer.rawValue, now)
            })
    }

    // MARK: The app PIN and the duress PIN (D-047)

    struct PinState: Equatable {
        var hasPin: Bool
        var hasDuressPin: Bool
    }

    var pinState: PinState {
        let bits = void_engine_pin_state(handle)
        return PinState(hasPin: bits & 1 != 0, hasDuressPin: bits & 2 != 0)
    }

    /// About a second of Argon2id: call it off the main thread.
    func setPin(_ pin: String, duress: String?) throws {
        let unlock = Array(pin.utf8)
        let duressBytes = duress.map { Array($0.utf8) } ?? []
        let status = unlock.withUnsafeBufferPointer { u in
            duressBytes.withUnsafeBufferPointer { d in
                void_engine_set_pin(
                    handle, u.baseAddress, UInt(u.count), duressBytes.isEmpty ? nil : d.baseAddress,
                    UInt(d.count))
            }
        }
        try check(status)
    }

    func clearPin() throws {
        try check(void_engine_clear_pin(handle))
    }

    enum PinCheck { case unlock, duress, wrong }

    /// Classify a PIN entered at the lock screen. About a second whatever it
    /// is; call it off the main thread.
    func checkPin(_ pin: String) -> PinCheck {
        let bytes = Array(pin.utf8)
        let outcome = bytes.withUnsafeBufferPointer {
            void_engine_check_pin(handle, $0.baseAddress, UInt($0.count))
        }
        switch outcome.rawValue {
        case 0: return .unlock
        case 1: return .duress
        default: return .wrong
        }
    }

    // MARK: The recovery file (D-047)

    /// A passphrase-sealed recovery file. Argon2id at 256 MiB: a second or
    /// two, off the main thread.
    func exportRecoveryFile(passphrase: String, includeMessages: Bool) throws -> Data {
        let pass = Array(passphrase.utf8)
        var out = VoidBytes()
        let status = pass.withUnsafeBufferPointer {
            void_engine_export(handle, $0.baseAddress, UInt($0.count), includeMessages, &out)
        }
        let buffer = CoreBuffer(out)
        try check(status)
        return Data(buffer.array)
    }

    /// Replace this phone's fresh, unused Void with one restored from a
    /// recovery file. The caller must have released its own engine for
    /// `dataDirectory` first. Refuses (`.failed`) if that Void was used.
    static func restore(
        dataDirectory: URL, kek: inout [UInt8], backing: VaultBacking, archive: Data,
        passphrase: String, nowMs: UInt64
    ) throws -> VoidCore {
        defer {
            for i in kek.indices { kek[i] = 0 }
        }
        guard kek.count == 32 else { throw VoidError.badArgument }
        var raw: OpaquePointer?
        let pass = Array(passphrase.utf8)
        let bytes = [UInt8](archive)
        let status = dataDirectory.path.withCString { dir in
            kek.withUnsafeBufferPointer { key in
                bytes.withUnsafeBufferPointer { a in
                    pass.withUnsafeBufferPointer { p in
                        void_engine_import(
                            dir, key.baseAddress, backing.raw, a.baseAddress, UInt(a.count),
                            p.baseAddress, UInt(p.count), nowMs, &raw)
                    }
                }
            }
        }
        try check(status)
        guard let raw else { throw VoidError.failed }
        return VoidCore(adopting: raw)
    }

    private init(adopting raw: OpaquePointer) {
        handle = raw
    }

    // MARK: Duress

    /// The RAM and store half of duress destruction (FR-STOR-02). The hardware
    /// half — deleting the key the database is wrapped under — is
    /// `KeyVault.destroy`, and must happen first (D-017).
    func duressDestroy() throws {
        try check(void_engine_duress_destroy(handle))
    }
}

// MARK: - Contact events

/// Something that happened to a contact or an invitation.
enum ContactEvent: Equatable {
    /// Someone accepted one of our invitations. They are a contact now.
    case added(inviteId: Data, fingerprint: Data, name: String, firstMessage: String)
    /// One of our invitations expired unaccepted and was forgotten.
    case inviteExpired(inviteId: Data)
    /// An invitation the user opened has arrived and verified. Show who it is
    /// from, then connect with `confirmInvite`.
    case inviteReady(fetchId: Data, fingerprint: Data, inviterName: String)
    /// An invitation the user opened could not be used.
    case inviteFailed(fetchId: Data, reason: InviteFailure)
    /// A contact confirmed the session the user sends on: whoever the user
    /// connected with has them now (D-038).
    case confirmed(fingerprint: Data)
    /// Something shown about a contact changed: they set the disappearing
    /// timer (D-047).
    case changed(fingerprint: Data)
    /// Messages were deleted — expired, or a history cleared (D-047).
    case historyChanged
}

/// How long this phone keeps messages (FR-STOR-04, D-047).
enum RetentionPolicy: Hashable, CaseIterable {
    case oneDay, oneWeek, thirtyDays, oneYear, forever

    /// The core's code for this policy (`void_engine_set_retention`).
    var code: UInt8 {
        switch self {
        case .oneDay: return 1
        case .oneWeek: return 2
        case .thirtyDays: return 3
        case .oneYear: return 4
        case .forever: return 5
        }
    }

    init?(code: UInt8) {
        switch code {
        case 1: self = .oneDay
        case 2: self = .oneWeek
        case 3: self = .thirtyDays
        case 4: self = .oneYear
        case 5: self = .forever
        default: return nil
        }
    }

    /// FR-STOR-04: "with the shortest options presented first". The ordering is
    /// the requirement, so it lives in the type rather than in a view that
    /// might get reordered during a redesign.
    static var ordered: [RetentionPolicy] {
        [.oneDay, .oneWeek, .thirtyDays, .oneYear, .forever]
    }

    var label: String {
        switch self {
        case .oneDay: return "24 hours"
        case .oneWeek: return "7 days"
        case .thirtyDays: return "30 days"
        case .oneYear: return "1 year"
        case .forever: return "Keep until I delete them"
        }
    }

    var consequence: String {
        switch self {
        case .forever:
            return "Messages stay on this phone until you delete them. If your phone is taken "
                + "while unlocked, everything is there."
        default:
            return "Messages are deleted from this phone automatically. Once deleted they "
                + "cannot be recovered, by you or by anyone else."
        }
    }
}

/// A conversation's disappearing-message timer (FR-MSG-09, D-047). The raw
/// values are the core's codes.
enum DisappearingTimer: UInt8, CaseIterable, Identifiable {
    case off = 0
    case oneHour = 1
    case oneDay = 2
    case oneWeek = 3
    case thirtyDays = 4

    var id: UInt8 { rawValue }

    /// Shortest first, off last — the same order as the history setting.
    static var ordered: [DisappearingTimer] { [.oneHour, .oneDay, .oneWeek, .thirtyDays, .off] }

    var label: String {
        switch self {
        case .off: return "Off"
        case .oneHour: return "1 hour"
        case .oneDay: return "1 day"
        case .oneWeek: return "1 week"
        case .thirtyDays: return "30 days"
        }
    }
}

/// Why an invitation the user opened could not be used.
enum InviteFailure: Equatable {
    case expired
    case invalid
    case timedOut

    /// FR-UI-03: plain language, and a next step.
    var explanation: String {
        switch self {
        case .expired:
            return "This invitation has expired. Ask them for a new one."
        case .invalid:
            return "This invitation couldn't be read. Ask them to send it again."
        case .timedOut:
            return "Their invitation never arrived. It may have been used by someone else or "
                + "cancelled. Ask them for a new one."
        }
    }
}

// MARK: - Stored messages

/// One message from the stored history.
struct StoredMessage: Equatable {
    /// The engine's record id: stable for the message's life.
    let id: UInt64
    let isOutgoing: Bool
    let delivery: DeliveryState
    let timestamp: Date
    /// The message, or a file's caption.
    let text: String
    /// The file it carries, if it carries one.
    let attachment: AttachmentInfo?
    /// In a group, who wrote it.
    var author: MessageAuthor? = nil
    /// A line about a group itself — "Ada added Cal" — not something said.
    var isNotice = false
}

/// Who wrote a message in a group.
struct MessageAuthor: Equatable {
    let fingerprint: Data
    let name: String
}

// MARK: - Groups

/// A group conversation (D-035), as the core describes it.
struct GroupSummary: Equatable {
    let id: Data
    let name: String
    /// Whether the user is still in it.
    let isActive: Bool
    /// Whether the user made it, and so can rename it and change members.
    let isAdmin: Bool
    /// The admin first.
    let members: [GroupMember]
}

struct GroupMember: Equatable, Identifiable {
    let fingerprint: Data
    let name: String
    let isContact: Bool
    var id: Data { fingerprint }
}

// MARK: - Trust state

/// How verified a contact is (FR-DISC-04, FR-DISC-05).
///
/// Three states with no "probably fine" middle: a changed key blocks messaging
/// rather than warning about it, and that is enforced in the Rust engine, not
/// here. This enum only decides how to say so.
enum TrustState {
    case unverified
    case verified
    case keyChanged

    var canSend: Bool { self != .keyChanged }

    var statusLine: String {
        switch self {
        case .unverified: return "Not verified yet"
        case .verified: return "Verified in person"
        case .keyChanged: return "Their security code changed"
        }
    }

    var guidance: String {
        switch self {
        case .unverified:
            return "Anyone could be at the other end of this conversation. Compare security "
                + "codes with them in person or on a call you trust."
        case .verified:
            return "You compared security codes with this person. Messages are for them alone."
        case .keyChanged:
            return "This can happen if they reinstalled Void or switched devices. It can also "
                + "mean someone is intercepting this conversation. Messaging is paused until "
                + "you check with them through another channel."
        }
    }
}

// MARK: - Delivery state

/// Per-message delivery state (NFR-REL-04).
enum DeliveryState {
    case queued
    case deposited
    case collected
    case failed
    case received
    /// Outgoing: they have seen it. Incoming: this user has (D-051).
    case read

    /// The byte `void_engine_messages` encodes.
    init(code: UInt8) {
        switch code {
        case 0: self = .queued
        case 1: self = .deposited
        case 2: self = .collected
        case 3: self = .failed
        case 5: self = .read
        default: self = .received
        }
    }

    /// FR-UI-03: plain language. "Waiting to send" and not a clock icon the
    /// user has to learn, and never "sent" for something that is only queued.
    var label: String {
        switch self {
        case .queued: return "Waiting to send"
        case .deposited: return "Sent"
        case .collected: return "Delivered"
        case .failed: return "Could not send"
        case .received: return ""
        case .read: return "Read"
        }
    }
}
