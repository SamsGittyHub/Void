//! The client engine: sessions, contacts, sending and receiving.
//!
//! This ties the protocol, the transport, the scheduler, and the store
//! together. It is the layer the FFI exposes to Swift and Kotlin, so its API is
//! deliberately small and its state machine explicit.
//!
//! ## Ordering guarantees, and the one that matters
//!
//! [`Engine::send`] refuses to send to a contact whose trust state is
//! `KeyChanged` (FR-DISC-05). That check is in exactly one place — right here,
//! before anything is encrypted — so that no future code path can route around
//! it. A UI that forgot to grey out the send button still cannot send.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use void_crypto::{rand, Zeroize};
use void_proto::attachment::{Attachment, BlobId};
use void_proto::call::{
    CallAnswer, CallEnd, CallOffer, CallRoster, CallSignal, EndReason, Role, RosterEntry,
    MAX_GROUP_VIDEO, MAX_GROUP_VOICE,
};
use void_proto::content::Content;
use void_proto::envelope::{self, Deposit};
use void_proto::handshake::{self, Established, InitialMessage, PrekeyBundle, PrekeySecrets};
use void_proto::identity::{Identity, IdentityPublic, IdentitySeeds};
use void_proto::invite::{self, Invite, InviteBody, ShortInvite};
use void_proto::push::WakeKind;
use void_proto::queue::{DepositKey, QueueId, QueueSecret, DEFAULT_TTL_SECONDS};
use void_proto::ratchet::{Message as RatchetMessage, Ratchet};
use void_proto::record::{self, Reassembler, Record, RecordKind, RECORD_SIZE};
use void_proto::wire::{Reader, Writer};
use void_relay::protocol::{Frame, FrameType};
use void_store::db::{Kind, Store};
use void_store::model::{
    Contact, DeliveryState, Direction, Group, Settings, StoredMessage, TrustState,
};
use void_store::retention::{effective_expiry, RetentionPolicy};

use crate::scheduler::{Action, Scheduler};
use crate::transport::{Transport, TransportKind};
use crate::{ClientError, ClientResult};

#[path = "engine_groups.rs"]
mod groups;

#[path = "engine_profile.rs"]
mod profile;

#[path = "engine_manage.rs"]
mod manage;

#[path = "engine_push.rs"]
mod push;
#[path = "engine_receipts.rs"]
mod receipts;
pub use manage::{BlockedContact, PIN_PARAMS};

#[path = "engine_lanes.rs"]
mod lanes_engine;
pub use lanes_engine::{COVER_MAILBOXES, EPOCH_SKEW_SECONDS};

/// The key to deposit to a contact on at `now` (Unix seconds): their mailbox
/// for that UTC day (D-048).
pub(crate) fn send_key(established: &Established, now: u64) -> DepositKey {
    established
        .send_queue
        .for_epoch(void_proto::queue::epoch_of(now))
        .deposit_key()
}

/// One conversation.
///
/// The two queues live inside [`Established`], derived from the handshake
/// output rather than chosen by either party — see
/// `void_proto::handshake::derive_pair_queues`.
pub struct Session {
    /// The peer.
    pub contact: Contact,
    /// The ratchet and the per-direction queues. Everything sent to this
    /// contact goes out on this one.
    pub established: Established,
    /// Reassembles fragmented incoming payloads.
    reassembler: Reassembler,
    /// A second session with the same contact, while both may be in use
    /// (D-038). Collected from, never sent on.
    standby: Option<Standby>,
}

/// The other session, when two with one contact are in play (D-038).
///
/// Two handshakes can cross — both people scanned each other's code — or a
/// session can be replaced before its handshake was ever answered: someone
/// scanned a new code because the first attempt looked stuck. Each side then
/// holds a session the other may or may not have. Dropping the older one, as
/// the engine used to, left the two ends on different sessions as often as
/// not, every message after that undeliverable, and nothing on either screen
/// saying so. Kept as a standby instead, it is still collected from, so
/// nothing sent on it is lost, until the two ends have settled on one — the
/// one with the lower session id, a choice both make the same way — or it is
/// known that the other side never had it.
struct Standby {
    established: Established,
    reassembler: Reassembler,
    /// Unix seconds before which it is kept even if nothing ever arrives on
    /// it: until then the other side might still accept the handshake that
    /// made it.
    keep_until: u64,
    /// Set, to when, once the other side is known to have settled on the
    /// primary; the standby is dropped after its next full collection, which
    /// picks up anything the other side sent on it before settling.
    retire_at: Option<u64>,
    /// Whether a confirmation has gone out on the primary to steer the other
    /// side onto it. In memory only: sending a second one after a restart
    /// costs one record.
    nudged: bool,
}

/// How long a standby whose handshake was never answered is kept (D-038). An
/// invitation the app makes is open for a day and its maker accepts
/// handshakes for [`INVITE_ACCEPT_GRACE_SECONDS`] after that; past both,
/// nobody can accept the handshake that made it. A day more for clock skew
/// and phones that were off.
const STANDBY_KEEP_SECONDS: u64 = 2 * 24 * 60 * 60 + INVITE_ACCEPT_GRACE_SECONDS;

/// An id for one session that both ends compute alike, from the queue pair
/// the handshake derived: one side's send queue is the other's receive queue.
/// Never transmitted; used only to pick which of two sessions to keep.
fn alloc_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn session_id(established: &Established) -> [u8; 32] {
    let a = established.send_queue.secret();
    let b = established.recv_queue.secret();
    let (low, high) = if a <= b { (a, b) } else { (b, a) };
    void_crypto::blake3::hash_parts(&[b"void/v1/session-id", low, high])
}

/// A message waiting to be deposited.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OutboxItem {
    /// Which conversation.
    pub contact_fingerprint: [u8; 32],
    /// The deposit, already sealed.
    pub deposit: Deposit,
    /// The stored-message record id this belongs to, so delivery state can be
    /// updated when it lands.
    pub message_id: u64,
    /// How many attempts have been made.
    pub attempts: u32,
    /// The store record id backing this item, if a store is attached. Not
    /// part of the wire encoding — it *is* the id of the record that holds
    /// the encoding, assigned when the record is inserted or restored.
    persisted_id: Option<u64>,
    /// The `Kind::Message` record this fragment carries, if it carries one.
    /// Persisted with the item, so a restored outbox can still move that
    /// message to "Sent" once its last fragment lands.
    stored_message_id: Option<u64>,
    /// Whether this carries a call signal. Signals go out ahead of queued
    /// message fragments and are never written to disk: a call does not
    /// survive a restart, so neither does its ringing.
    signal: bool,
    /// Whether the relay should wake the reader's phone when this lands
    /// (D-052). Set on a message's last fragment only, so a long message
    /// pushes once, when it can be read.
    wake: Option<WakeKind>,
}

/// Bookkeeping for an attached store: which record id backs which in-memory
/// object, so a mutation updates the existing record instead of leaking a new
/// one on every change.
///
/// `Engine` holds this behind `Option` rather than being generic over
/// [`Store`], for the same reason it holds its transport as `Box<dyn
/// Transport>`: a caller that does not want persistence — most of this
/// crate's own tests — should not have to specify a backend to get an
/// `Engine`.
struct Persisted {
    store: Box<dyn Store>,
    settings_id: u64,
    contacts: BTreeMap<[u8; 32], u64>,
    sessions: BTreeMap<[u8; 32], u64>,
    queues: BTreeMap<[u8; 32], u64>,
    /// Engine-assigned outgoing message id → the `Kind::Message` record id,
    /// so the delivery state can be updated once every fragment of that
    /// message has left the outbox. Incoming messages need no entry here:
    /// nothing updates them again after they are stored.
    outgoing_messages: BTreeMap<u64, u64>,
    /// Invitation id → its `Kind::Invite` record id.
    invites: BTreeMap<QueueId, u64>,
    /// Group id → its `Kind::Group` record id.
    groups: BTreeMap<[u8; 32], u64>,
    /// Fragments of messages still arriving → their `Kind::Inbox` record ids.
    inbox: BTreeMap<(FragmentSource, u64), Vec<u64>>,
    /// Blocked identity → its `Kind::Blocked` record id (D-047).
    blocked: BTreeMap<[u8; 32], u64>,
    /// The `Kind::Pin` record, when a PIN is set (D-047).
    pin: Option<u64>,
    /// The `Kind::Mailboxes` record (D-048).
    mailboxes: Option<u64>,
    /// Whether an inbox write is waiting for a flush. Fragments are written
    /// as they arrive and flushed once per retrieval, not once per fragment:
    /// a flush rewrites the whole file.
    inbox_dirty: bool,
}

/// Which reassembler a stored fragment belongs to.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum FragmentSource {
    /// A session's receive queue, by the contact's fingerprint.
    Session([u8; 32]),
    /// An invitation's intro queue, by the invitation's id.
    Invite(QueueId),
    /// An opened invitation's parked body, by its drop queue's id. Kept until
    /// the invitation is used, so cancelling, scanning the code again, or a
    /// restart in between finds what was already collected — the relay has
    /// deleted it and will not hand it over twice.
    Fetch(QueueId),
    /// A contact's standby session (D-038), by the contact's fingerprint.
    Standby([u8; 32]),
}

impl Persisted {
    fn new(store: Box<dyn Store>, settings_id: u64) -> Persisted {
        Persisted {
            store,
            settings_id,
            contacts: BTreeMap::new(),
            sessions: BTreeMap::new(),
            queues: BTreeMap::new(),
            outgoing_messages: BTreeMap::new(),
            invites: BTreeMap::new(),
            groups: BTreeMap::new(),
            inbox: BTreeMap::new(),
            inbox_dirty: false,
            blocked: BTreeMap::new(),
            pin: None,
            mailboxes: None,
        }
    }
}

/// Insert a record for `fingerprint` the first time it is seen, or overwrite
/// its existing one on every later call — the shared shape behind persisting
/// a contact, a session, or a queue pair, all of which are keyed by
/// fingerprint but have no natural record id of their own.
fn upsert(
    store: &mut dyn Store,
    ids: &mut BTreeMap<[u8; 32], u64>,
    fingerprint: [u8; 32],
    kind: Kind,
    payload: &[u8],
) -> ClientResult<()> {
    match ids.get(&fingerprint) {
        Some(&id) => store.update(id, payload).map_err(|_| ClientError::Storage),
        None => {
            let id = store
                .insert(kind, 0, payload)
                .map_err(|_| ClientError::Storage)?;
            ids.insert(fingerprint, id);
            Ok(())
        }
    }
}

/// Encode a `Kind::Session` record: the fingerprint it belongs to, plus the
/// ratchet state. The peer's identity is not repeated here — it is already
/// the contact's identity in the matching `Kind::Contact` record.
///
/// A standby session (D-038), when there is one, follows: its ratchet, its
/// queue pair, and when it may be dropped. A record without one is exactly
/// the format written before standbys existed, so those still load.
fn encode_session_record(
    fingerprint: [u8; 32],
    ratchet: &Ratchet,
    standby: Option<&Standby>,
) -> Vec<u8> {
    let mut w = Writer::new();
    w.raw(&fingerprint).bytes32(&ratchet.serialize());
    if let Some(standby) = standby {
        let e = &standby.established;
        w.u8(1)
            .bytes32(&e.ratchet.serialize())
            .raw(e.send_queue.secret())
            .u32(e.send_queue.generation())
            .raw(e.recv_queue.secret())
            .u32(e.recv_queue.generation())
            .u64(standby.keep_until)
            .u64(standby.retire_at.unwrap_or(0));
    }
    w.finish()
}

/// A standby session as stored: everything but the peer's identity, which is
/// the contact's.
struct StoredStandby {
    ratchet: Ratchet,
    send_queue: QueueSecret,
    recv_queue: QueueSecret,
    keep_until: u64,
    retire_at: Option<u64>,
}

fn decode_session_record(bytes: &[u8]) -> ClientResult<([u8; 32], Ratchet, Option<StoredStandby>)> {
    let bad = |_| ClientError::Storage;
    let mut r = Reader::new(bytes);
    let fingerprint = r.array::<32>().map_err(bad)?;
    let ratchet = Ratchet::deserialize(r.bytes32_max(64 * 1024).map_err(bad)?).map_err(bad)?;
    let standby = if r.remaining() > 0 {
        if r.u8().map_err(bad)? != 1 {
            return Err(ClientError::Storage);
        }
        let ratchet = Ratchet::deserialize(r.bytes32_max(64 * 1024).map_err(bad)?).map_err(bad)?;
        let send_secret = r.array::<32>().map_err(bad)?;
        let send_generation = r.u32().map_err(bad)?;
        let recv_secret = r.array::<32>().map_err(bad)?;
        let recv_generation = r.u32().map_err(bad)?;
        let keep_until = r.u64().map_err(bad)?;
        let retire_at = r.u64().map_err(bad)?;
        Some(StoredStandby {
            ratchet,
            send_queue: QueueSecret::from_parts(send_secret, send_generation),
            recv_queue: QueueSecret::from_parts(recv_secret, recv_generation),
            keep_until,
            retire_at: (retire_at != 0).then_some(retire_at),
        })
    } else {
        None
    };
    r.finish().map_err(bad)?;
    Ok((fingerprint, ratchet, standby))
}

/// Encode a `Kind::Queue` record: the fingerprint it belongs to, plus the
/// send and receive queue secrets for that conversation.
fn encode_queue_record(fingerprint: [u8; 32], send: &QueueSecret, recv: &QueueSecret) -> Vec<u8> {
    let mut w = Writer::new();
    w.raw(&fingerprint)
        .raw(send.secret())
        .u32(send.generation())
        .raw(recv.secret())
        .u32(recv.generation());
    w.finish()
}

fn decode_queue_record(bytes: &[u8]) -> ClientResult<([u8; 32], QueueSecret, QueueSecret)> {
    let mut r = Reader::new(bytes);
    let fingerprint = r.array::<32>().map_err(|_| ClientError::Storage)?;
    let send_secret = r.array::<32>().map_err(|_| ClientError::Storage)?;
    let send_generation = r.u32().map_err(|_| ClientError::Storage)?;
    let recv_secret = r.array::<32>().map_err(|_| ClientError::Storage)?;
    let recv_generation = r.u32().map_err(|_| ClientError::Storage)?;
    r.finish().map_err(|_| ClientError::Storage)?;
    Ok((
        fingerprint,
        QueueSecret::from_parts(send_secret, send_generation),
        QueueSecret::from_parts(recv_secret, recv_generation),
    ))
}

/// Encode a `Kind::Outbox` record. `persisted_id` is not part of the
/// encoding — it *is* the id of the record the encoding lives in. A
/// `stored_message_id` of zero means the item carries no stored message.
fn encode_outbox_item(item: &OutboxItem) -> Vec<u8> {
    let mut w = Writer::new();
    w.raw(&item.contact_fingerprint)
        .u64(item.message_id)
        .u32(item.attempts)
        .bytes32(&item.deposit.encode())
        .u64(item.stored_message_id.unwrap_or(0));
    // D-052, trailing so items written before it still decode.
    if let Some(kind) = item.wake {
        w.u8(kind.to_byte());
    }
    w.finish()
}

fn decode_outbox_item(bytes: &[u8]) -> ClientResult<OutboxItem> {
    let mut r = Reader::new(bytes);
    let contact_fingerprint = r.array::<32>().map_err(|_| ClientError::Storage)?;
    let message_id = r.u64().map_err(|_| ClientError::Storage)?;
    let attempts = r.u32().map_err(|_| ClientError::Storage)?;
    let deposit = Deposit::decode(r.bytes32_max(4096).map_err(|_| ClientError::Storage)?)
        .map_err(|_| ClientError::Storage)?;
    let stored_message_id = r.u64().map_err(|_| ClientError::Storage)?;
    let wake = if r.remaining() > 0 {
        Some(
            WakeKind::from_byte(r.u8().map_err(|_| ClientError::Storage)?)
                .map_err(|_| ClientError::Storage)?,
        )
    } else {
        None
    };
    r.finish().map_err(|_| ClientError::Storage)?;
    Ok(OutboxItem {
        contact_fingerprint,
        deposit,
        message_id,
        attempts,
        persisted_id: None,
        stored_message_id: (stored_message_id != 0).then_some(stored_message_id),
        signal: false,
        wake,
    })
}

/// Encode a `Kind::Invite` record: the intro queue, when to forget it, the
/// name for whoever accepts, and the prekey secrets. The caller zeroizes the
/// result once the store has copied it.
fn encode_invite_record(invite: &PendingInvite) -> Vec<u8> {
    let mut secrets = invite.secrets.serialize();
    let mut w = Writer::new();
    w.raw(invite.intro_queue.secret())
        .u32(invite.intro_queue.generation())
        .u64(invite.forget_after)
        .bytes16(invite.contact_label.as_bytes())
        .bytes32(&secrets)
        .bytes16(invite.link.as_bytes());
    match invite.drop_id {
        Some(id) => {
            w.u8(1).raw(&id);
        }
        None => {
            w.u8(0).raw(&[0u8; 16]);
        }
    }
    secrets.zeroize();
    w.finish()
}

fn decode_invite_record(bytes: &[u8]) -> ClientResult<PendingInvite> {
    let mut r = Reader::new(bytes);
    let secret = r.array::<32>().map_err(|_| ClientError::Storage)?;
    let generation = r.u32().map_err(|_| ClientError::Storage)?;
    let forget_after = r.u64().map_err(|_| ClientError::Storage)?;
    let label = r.bytes16().map_err(|_| ClientError::Storage)?;
    let contact_label = core::str::from_utf8(label)
        .map_err(|_| ClientError::Storage)?
        .to_string();
    let secrets =
        PrekeySecrets::deserialize(r.bytes32_max(8 * 1024).map_err(|_| ClientError::Storage)?)
            .map_err(|_| ClientError::Storage)?;
    let link = core::str::from_utf8(r.bytes16().map_err(|_| ClientError::Storage)?)
        .map_err(|_| ClientError::Storage)?
        .to_string();
    let has_drop = r.u8().map_err(|_| ClientError::Storage)?;
    let drop = r.array::<16>().map_err(|_| ClientError::Storage)?;
    r.finish().map_err(|_| ClientError::Storage)?;
    Ok(PendingInvite {
        secrets,
        intro_queue: QueueSecret::from_parts(secret, generation),
        reassembler: Reassembler::new(INVITE_REASSEMBLY_SLOTS),
        forget_after,
        contact_label,
        link,
        drop_id: match has_drop {
            0 => None,
            1 => Some(drop),
            _ => return Err(ClientError::Storage),
        },
    })
}

/// Encode a `Kind::Inbox` record: which reassembler the fragment belongs to,
/// then the fragment itself as it arrived.
fn encode_inbox_record(source: FragmentSource, record: &[u8; RECORD_SIZE]) -> Vec<u8> {
    let mut w = Writer::new();
    match source {
        FragmentSource::Session(fp) => {
            w.u8(1).raw(&fp);
        }
        FragmentSource::Invite(id) => {
            w.u8(2).raw(&id).raw(&[0u8; 16]);
        }
        FragmentSource::Fetch(id) => {
            w.u8(3).raw(&id).raw(&[0u8; 16]);
        }
        FragmentSource::Standby(fp) => {
            w.u8(4).raw(&fp);
        }
    }
    w.raw(record);
    w.finish()
}

fn decode_inbox_record(bytes: &[u8]) -> Option<(FragmentSource, Record)> {
    let mut r = Reader::new(bytes);
    let tag = r.u8().ok()?;
    let key = r.array::<32>().ok()?;
    let record = Record::decode(r.raw(RECORD_SIZE).ok()?).ok()?;
    r.finish().ok()?;
    let short_id = || {
        let mut id = [0u8; 16];
        id.copy_from_slice(&key[..16]);
        id
    };
    let source = match tag {
        1 => FragmentSource::Session(key),
        2 => FragmentSource::Invite(short_id()),
        3 => FragmentSource::Fetch(short_id()),
        4 => FragmentSource::Standby(key),
        _ => return None,
    };
    Some((source, record))
}

/// Whether the engine will tolerate a non-Tor transport.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SecurityMode {
    /// Production. Only a Tor transport is accepted.
    Enforcing,
    /// Tests and the reference CLI. A direct transport is accepted and the
    /// caller is expected to warn the user loudly and continuously.
    InsecureForTesting,
}

/// How long past its advertised expiry an invitation is still accepted.
///
/// The invitee's client checks the expiry when it opens the link (`invite::open`).
/// The handshake it sends after that is uploaded one record per emission
/// slot, so it takes minutes to land — or hours, if their phone went offline
/// right after they scanned. The initial message carries no timestamp to judge
/// it by, so the inviter keeps the prekey secrets for this long after the link
/// itself has stopped opening, rather than refusing a handshake that was
/// started in time.
pub const INVITE_ACCEPT_GRACE_SECONDS: u64 = 24 * 60 * 60;

/// How long an incoming call rings on the callee's screen before it is given up
/// as missed.
pub const RING_TIMEOUT_SECONDS: u64 = 60;

/// The oldest an offer can be when it arrives and still ring.
///
/// Offers wait in a mailbox like any message, so one can arrive long after its
/// caller gave up — an hour later, if the callee's phone was off. Ringing then
/// would put the user on a call with nobody. Past this age an offer is reported
/// as a missed call instead.
///
/// A live offer usually arrives within a minute, but not reliably. Whenever its
/// ratchet chain carries an ML-KEM step (D-005) it is four records, which
/// take four emission slots to leave, and the caller's own retrievals take some
/// of those slots. The callee's jittered retrieval then adds up to 35 seconds.
/// The age is also measured across two devices' clocks. Set to a minute, this
/// failed about one call in 300 in simulation, reporting as missed a call that
/// should have rung; two minutes covers the delay with room for clock skew.
pub const OFFER_MAX_AGE_SECONDS: u64 = 120;

/// How long the caller waits for an answer before giving up as missed.
///
/// Longer than the callee's ring, by exactly the oldest an offer may be when it
/// starts ringing: an offer that reaches the callee late still gets its full
/// ring, and the caller is still waiting when the callee picks up. A caller
/// timing out on the callee's clock would hang up on calls the callee answered.
///
/// A backstop, not the usual end: a callee whose ring runs out says so, and
/// the caller stops when that arrives. This timer is for a callee who went
/// offline mid-ring and never will.
pub const CALLER_TIMEOUT_SECONDS: u64 = OFFER_MAX_AGE_SECONDS + RING_TIMEOUT_SECONDS;

/// How long an opened short invitation is waited for before giving up.
///
/// Collection normally takes one retrieval. It takes longer when the person
/// who made the invitation is still uploading it — they showed the code the
/// moment they made it — or put their phone away before it finished, in
/// which case it arrives once their Void is open again. Giving up sooner than
/// the invitation itself expires turned that into a failure on the scanning
/// side, so the wait is as long as an invitation made by the app lasts; the
/// app says what it is waiting for meanwhile.
pub const INVITE_FETCH_TIMEOUT_SECONDS: u64 = 24 * 60 * 60;

/// Longest local contact name kept, in bytes.
const MAX_CONTACT_NAME_LEN: usize = 128;

/// The longest prefix of `s` that fits `max` bytes and ends on a character
/// boundary.
fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// The outbox owner recorded for an invitation's upload.
///
/// Outbox items are owned by a contact fingerprint, and an invitation has no
/// contact yet. This value cannot be a fingerprint in practice — sixteen fixed
/// bytes of a BLAKE3 output — so revoking a contact never touches an upload,
/// and cancelling the invitation can find its own.
fn invite_upload_owner(id: &QueueId) -> [u8; 32] {
    let mut owner = [0xFFu8; 32];
    owner[..16].copy_from_slice(id);
    owner
}

/// How many partial handshakes one invitation's reassembler holds.
///
/// A handshake is one message, so a single slot would do for an honest
/// invitee. The intro queue's deposit key is in every copy of the link,
/// though, so strangers depositing junk is expected — a little room keeps one
/// junk fragment from evicting the real handshake mid-arrival.
const INVITE_REASSEMBLY_SLOTS: usize = 16;

/// An invitation this engine published and is waiting for someone to accept.
///
/// Owned by the engine, not the platform layer, because accepting one is
/// part of the receive schedule: the intro queue is polled in the same
/// retrieval slot as every session queue (D-014), and the partial handshake
/// has to outlive any one poll.
struct PendingInvite {
    /// The prekey secrets the bundle was signed over. Consumed — and only
    /// then removed — when a handshake against them verifies (FR-DISC-02).
    secrets: PrekeySecrets,
    /// The queue the invitee deposits their handshake into.
    intro_queue: QueueSecret,
    /// Fragments of a handshake that has partly arrived.
    ///
    /// Kept across retrievals because the relay deletes each record as it
    /// hands it over. A handshake is about thirteen records uploaded one per
    /// emission slot, so a retrieval landing mid-upload is the normal case;
    /// a reassembler that lived only for one poll threw those records away
    /// and the contact never appeared.
    reassembler: Reassembler,
    /// Unix seconds after which this invitation is forgotten, including
    /// [`INVITE_ACCEPT_GRACE_SECONDS`].
    forget_after: u64,
    /// The local name for whoever accepts. Never transmitted.
    contact_label: String,
    /// The link, so the app can show the code again. Empty for a bundle made
    /// with [`Engine::create_bundle`], which has no link of its own.
    link: String,
    /// The relay queue this invitation's body is parked in, if it is a short
    /// invitation — so the engine recognises its own link when it is opened
    /// here, rather than collecting (and so destroying) its own parked body.
    drop_id: Option<QueueId>,
}

/// An invitation the user opened, while its parked body is collected.
struct PendingFetch {
    /// The short link being collected. `None` for a full link, which carried
    /// everything and was ready the moment it opened.
    short: Option<ShortInvite>,
    /// Fragments of the parked body collected so far. The relay deletes each
    /// as it hands it over, so they are kept between retrievals.
    reassembler: Reassembler,
    /// Unix seconds after which collection gives up.
    give_up_after: u64,
    /// The verified invitation, once collected — waiting for the user to
    /// confirm it with [`Engine::confirm_invite`].
    body: Option<InviteBody>,
}

/// Why an invitation the user opened could not be used.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InviteFailure {
    /// It expired. The person who made it needs to make a new one.
    Expired,
    /// What was collected did not decrypt or verify.
    Invalid,
    /// Nothing arrived in [`INVITE_FETCH_TIMEOUT_SECONDS`] — the person who
    /// made it has probably not been online since, or it was already used.
    TimedOut,
}

/// An invitation ready to hand to someone.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CreatedInvite {
    /// The `void://` link. Also the QR payload.
    pub link: String,
    /// Identifies this invitation to [`Engine::cancel_invite`] and in
    /// [`ContactEvent`]s. It is the intro queue's id, which the relay already
    /// sees, so handing it to the platform layer reveals nothing new.
    pub id: QueueId,
}

/// Something that happened to a contact or an invitation, for the platform
/// layer to react to.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ContactEvent {
    /// Someone accepted one of our invitations. A session with them exists.
    Added {
        /// Which invitation they used.
        invite_id: QueueId,
        /// Who they are.
        contact_fingerprint: [u8; 32],
        /// The local name given to them — the invitation's contact label.
        name: String,
        /// Their first message. Empty if they sent none.
        first_message: String,
    },
    /// An invitation passed its expiry unaccepted and was forgotten.
    InviteExpired {
        /// Which invitation.
        invite_id: QueueId,
    },
    /// An invitation the user opened has been collected and verified. Show who
    /// it is from, then connect with [`Engine::confirm_invite`].
    InviteReady {
        /// The id [`Engine::open_invite`] returned.
        fetch_id: QueueId,
        /// The name its maker put on it. Not an identity — anyone can type any
        /// name, which is what the fingerprint is for.
        inviter_label: String,
        /// Its maker's fingerprint, so the app can show their security code,
        /// and notice a person who is already a contact, before connecting.
        inviter_fingerprint: [u8; 32],
    },
    /// An invitation the user opened could not be used.
    InviteFailed {
        /// The id [`Engine::open_invite`] returned.
        fetch_id: QueueId,
        /// Why.
        reason: InviteFailure,
    },
    /// A contact confirmed the session this side sends on (D-038): whoever
    /// accepted our handshake has it, so the person who scanned a code can be
    /// told they are connected — not merely that their half was sent.
    Confirmed {
        /// Who.
        contact_fingerprint: [u8; 32],
    },
    /// Something about a contact changed that the list or the conversation
    /// shows — they set the disappearing-message timer (D-047).
    Changed {
        /// Whose.
        contact_fingerprint: [u8; 32],
    },
    /// Messages were deleted — they expired, or a history was cleared — so a
    /// history on screen should be read again (D-047).
    HistoryChanged,
}

/// A fresh id for an outgoing message.
///
/// Random rather than a counter. The id travels inside the sealed record,
/// where only the recipient sees it, and it is what their reassembler groups
/// fragments by. A counter restarted at 1 whenever the outbox was empty at
/// launch, so a stalled partial left in the peer's reassembler from before
/// could absorb a new message's fragments and corrupt both; and on an intro
/// queue — whose deposit key is in every copy of the link — a predictable id
/// let a stranger aim junk fragments at a handshake that was still arriving.
fn new_message_id() -> ClientResult<u64> {
    rand::u64_().map_err(|_| ClientError::Entropy)
}

/// The client engine.
pub struct Engine {
    identity: Identity,
    settings: Settings,
    sessions: BTreeMap<[u8; 32], Session>,
    outbox: Vec<OutboxItem>,
    scheduler: Scheduler,
    transport: Box<dyn Transport>,
    mode: SecurityMode,
    /// Invitations we have published and are waiting on, keyed by their intro
    /// queue's id. Each is consumed by the first handshake that verifies
    /// against it (FR-DISC-02).
    pending_invites: BTreeMap<QueueId, PendingInvite>,
    /// Contact events waiting for the platform layer to collect.
    contact_events: Vec<ContactEvent>,
    /// Invitations the user opened, keyed by the id [`Engine::open_invite`]
    /// returned. Kept in memory only: collection takes seconds, and a restart
    /// in that window costs a rescan.
    fetches: BTreeMap<QueueId, PendingFetch>,
    /// The relay this engine reaches, as the platform addresses it — what a
    /// short invitation made here names, and what one opened here must name.
    relay: Option<String>,
    /// The attached store, if any. See [`Engine::new_persisted`] and
    /// [`Engine::restore`].
    persisted: Option<Persisted>,
    /// Calls in progress, at most one per contact.
    ///
    /// Deliberately not persisted. A call does not survive the process that
    /// was carrying its audio, and restoring one from disk would put the UI in
    /// a ringing state for a media connection that no longer exists.
    calls: BTreeMap<[u8; 32], ActiveCall>,
    /// Call events waiting for the platform layer to collect.
    call_events: Vec<CallEvent>,
    /// Contacts whose profile picture changed since the platform last asked
    /// (D-042).
    profile_changes: Vec<[u8; 32]>,
    /// Group conversations (D-035), by group id.
    groups: BTreeMap<[u8; 32], Group>,
    /// Group posts already received this run, so a second copy — the
    /// author's and the admin's forwarded one — is shown once. After a
    /// restart the stored history answers the same question.
    seen_posts: BTreeSet<[u8; 16]>,
    /// Records collected recently, by digest, so one delivered twice — its
    /// acknowledgement was lost on the way to the relay (D-037), or its
    /// sender retried a deposit whose answer was lost — is acknowledged
    /// again but not processed again.
    seen_records: SeenRecords,
    /// People this user blocked (D-047). No handshake from them is accepted.
    blocked: BTreeMap<[u8; 32], BlockedContact>,
    /// Contacts restored from a recovery file with no session yet (D-047):
    /// their name, verification and timer wait for them to reconnect.
    dormant: BTreeMap<[u8; 32], Contact>,
    /// The unlock and duress PIN hashes, when a PIN is set (D-047).
    pin: Option<void_store::vault::PinVerifier>,
    /// The latest time this engine was told, in Unix seconds — for choosing
    /// a day's mailbox where a caller has no time to hand.
    clock: u64,
    /// One lane per queue collected, by queue id (D-048).
    lanes: BTreeMap<QueueId, lanes_engine::Lane>,
    /// Opens each lane's isolated stream, once the platform has Tor (D-048).
    /// Without one, lanes are collected inline on `transport`.
    lane_opener: Option<Arc<dyn crate::lanes::LaneOpener>>,
    /// Where lanes' threads report.
    lane_reports: (
        std::sync::mpsc::Sender<crate::lanes::Report>,
        std::sync::mpsc::Receiver<crate::lanes::Report>,
    ),
    /// Cover seed and which days' mailboxes are emptied (D-048).
    mailboxes: lanes_engine::Mailboxes,
    /// Past days found empty, not yet folded into `mailboxes`.
    epochs_emptied: BTreeSet<([u8; 32], u64)>,
    /// Yesterday's cover mailboxes emptied this run.
    covers_emptied: BTreeSet<(u64, u32)>,
    /// When the retention sweep last ran (Unix seconds).
    last_sweep: u64,
    /// Whether a lane collected a record this tick (cover aside).
    collected_this_tick: bool,
    /// Messages received but not yet acknowledged with a delivery receipt
    /// (D-051), by contact. Sent as one receipt per contact on the next
    /// tick, so a burst of messages costs one record back, not one each.
    pending_delivered: BTreeMap<[u8; 32], Vec<void_proto::receipt::MessageRef>>,
    /// This phone's push tokens, if the platform gave any (D-052).
    push: Option<push::PushState>,
}

#[derive(Default)]
struct SeenRecords {
    order: std::collections::VecDeque<[u8; 32]>,
    set: BTreeSet<[u8; 32]>,
}

impl SeenRecords {
    /// Enough for every record of several conversations' worth of catching
    /// up; a duplicate only ever follows its original within one or two
    /// collections.
    const CAPACITY: usize = 4096;

    fn contains(&self, digest: &[u8; 32]) -> bool {
        self.set.contains(digest)
    }

    fn insert(&mut self, digest: [u8; 32]) {
        if self.set.insert(digest) {
            self.order.push_back(digest);
            if self.order.len() > Self::CAPACITY {
                if let Some(old) = self.order.pop_front() {
                    self.set.remove(&old);
                }
            }
        }
    }

    fn clear(&mut self) {
        self.order.clear();
        self.set.clear();
    }
}

impl Engine {
    /// Build an engine.
    ///
    /// Refuses a non-Tor transport in [`SecurityMode::Enforcing`]. This is the
    /// enforcement point for FR-TRANS-03 at runtime; the CI check is the
    /// enforcement point at build time. Both exist because either alone has
    /// been enough to ship a bypass in other products.
    pub fn new(
        identity: Identity,
        settings: Settings,
        transport: Box<dyn Transport>,
        mode: SecurityMode,
        now_ms: u64,
    ) -> ClientResult<Engine> {
        if mode == SecurityMode::Enforcing && !transport.kind().is_acceptable_for_production() {
            return Err(ClientError::InsecureTransport);
        }
        Ok(Engine {
            identity,
            settings,
            sessions: BTreeMap::new(),
            outbox: Vec::new(),
            scheduler: Scheduler::new(now_ms)?,
            transport,
            mode,
            pending_invites: BTreeMap::new(),
            contact_events: Vec::new(),
            fetches: BTreeMap::new(),
            relay: None,
            persisted: None,
            calls: BTreeMap::new(),
            call_events: Vec::new(),
            profile_changes: Vec::new(),
            groups: BTreeMap::new(),
            seen_posts: BTreeSet::new(),
            seen_records: SeenRecords::default(),
            blocked: BTreeMap::new(),
            dormant: BTreeMap::new(),
            pin: None,
            clock: now_ms / 1000,
            lanes: BTreeMap::new(),
            lane_opener: None,
            lane_reports: std::sync::mpsc::channel(),
            mailboxes: lanes_engine::Mailboxes::default(),
            epochs_emptied: BTreeSet::new(),
            covers_emptied: BTreeSet::new(),
            last_sweep: 0,
            collected_this_tick: false,
            pending_delivered: BTreeMap::new(),
            push: None,
        })
    }

    /// Build a fresh engine and start persisting it to `store` immediately.
    ///
    /// Writes the identity and settings before returning, so a process that
    /// crashes right after this call still has an identity to restore with
    /// [`Engine::restore`]. Everything created from here on — contacts,
    /// sessions, messages, and the outbox — is persisted as it happens.
    ///
    /// `identity_seeds` must be the seeds `identity` was built from
    /// ([`Identity::generate_with_seeds`] or the caller's own
    /// [`Identity::from_seeds`] call) — the store keeps the 96-byte seed
    /// triple, not the expanded keys, for the same reason the export archive
    /// does (`docs/PROTOCOL.md#13-export-archive`).
    pub fn new_persisted(
        identity: Identity,
        identity_seeds: &IdentitySeeds,
        settings: Settings,
        transport: Box<dyn Transport>,
        mode: SecurityMode,
        now_ms: u64,
        mut store: Box<dyn Store>,
    ) -> ClientResult<Engine> {
        store
            .insert(Kind::Identity, 0, &identity_seeds.encode())
            .map_err(|_| ClientError::Storage)?;
        let settings_id = store
            .insert(Kind::Setting, 0, &settings.encode())
            .map_err(|_| ClientError::Storage)?;
        store.flush().map_err(|_| ClientError::Storage)?;

        let mut engine = Engine::new(identity, settings, transport, mode, now_ms)?;
        engine.persisted = Some(Persisted::new(store, settings_id));
        Ok(engine)
    }

    /// Rebuild an engine from a store a previous run persisted to
    /// (FR-STOR-01's restart-survival requirement).
    ///
    /// Restores the identity, every contact and session (joined by
    /// fingerprint — a fingerprint present in only one of the contact,
    /// session, or queue tables is treated as a corrupted partial write and
    /// dropped rather than reconstructed halfway), settings, and the outbox.
    /// Runs the retention sweep once before returning (FR-STOR-04); the same
    /// sweep [`Engine::tick`] runs periodically afterwards.
    ///
    /// Fails if `store` holds no identity record — there is nothing to
    /// restore an engine from, and reaching for a fresh one silently instead
    /// would replace an existing identity, which every contact would then see
    /// as a key change.
    pub fn restore(
        mut store: Box<dyn Store>,
        transport: Box<dyn Transport>,
        mode: SecurityMode,
        now_ms: u64,
    ) -> ClientResult<Engine> {
        let identity_records = store
            .list(Kind::Identity)
            .map_err(|_| ClientError::Storage)?;
        let seeds_payload = &identity_records
            .first()
            .ok_or(ClientError::Storage)?
            .payload;
        let identity = IdentitySeeds::decode(seeds_payload)
            .map_err(|_| ClientError::Storage)?
            .identity();

        let settings_records = store
            .list(Kind::Setting)
            .map_err(|_| ClientError::Storage)?;
        let (settings, settings_id) = match settings_records.first() {
            Some(r) => (
                Settings::decode(&r.payload).map_err(|_| ClientError::Storage)?,
                r.id,
            ),
            None => {
                let s = Settings::default();
                let id = store
                    .insert(Kind::Setting, 0, &s.encode())
                    .map_err(|_| ClientError::Storage)?;
                (s, id)
            }
        };

        let mut contact_ids = BTreeMap::new();
        let mut contacts_by_fp: BTreeMap<[u8; 32], Contact> = BTreeMap::new();
        for r in store
            .list(Kind::Contact)
            .map_err(|_| ClientError::Storage)?
        {
            let contact = Contact::decode(&r.payload).map_err(|_| ClientError::Storage)?;
            let fp = contact.fingerprint();
            contact_ids.insert(fp, r.id);
            contacts_by_fp.insert(fp, contact);
        }

        let mut session_ids = BTreeMap::new();
        let mut ratchets_by_fp: BTreeMap<[u8; 32], (Ratchet, Option<StoredStandby>)> =
            BTreeMap::new();
        for r in store
            .list(Kind::Session)
            .map_err(|_| ClientError::Storage)?
        {
            let (fp, ratchet, standby) = decode_session_record(&r.payload)?;
            session_ids.insert(fp, r.id);
            ratchets_by_fp.insert(fp, (ratchet, standby));
        }

        let mut queue_ids = BTreeMap::new();
        let mut queues_by_fp: BTreeMap<[u8; 32], (QueueSecret, QueueSecret)> = BTreeMap::new();
        for r in store.list(Kind::Queue).map_err(|_| ClientError::Storage)? {
            let (fp, send_queue, recv_queue) = decode_queue_record(&r.payload)?;
            queue_ids.insert(fp, r.id);
            queues_by_fp.insert(fp, (send_queue, recv_queue));
        }

        let mut sessions = BTreeMap::new();
        let fingerprints: Vec<[u8; 32]> = contacts_by_fp.keys().copied().collect();
        for fp in fingerprints {
            let (Some(contact), Some((ratchet, standby)), Some((send_queue, recv_queue))) = (
                contacts_by_fp.remove(&fp),
                ratchets_by_fp.remove(&fp),
                queues_by_fp.remove(&fp),
            ) else {
                continue;
            };
            let peer = contact.identity.clone();
            let standby = standby.map(|s| Standby {
                established: Established {
                    ratchet: s.ratchet,
                    peer: peer.clone(),
                    send_queue: s.send_queue,
                    recv_queue: s.recv_queue,
                },
                reassembler: Reassembler::new(64),
                keep_until: s.keep_until,
                retire_at: s.retire_at,
                nudged: false,
            });
            sessions.insert(
                fp,
                Session {
                    contact,
                    established: Established {
                        ratchet,
                        peer,
                        send_queue,
                        recv_queue,
                    },
                    reassembler: Reassembler::new(64),
                    standby,
                },
            );
        }

        let mut outbox = Vec::new();
        let mut outgoing_messages = BTreeMap::new();
        for r in store.list(Kind::Outbox).map_err(|_| ClientError::Storage)? {
            let mut item = decode_outbox_item(&r.payload)?;
            item.persisted_id = Some(r.id);
            if let Some(stored) = item.stored_message_id {
                outgoing_messages.insert(item.message_id, stored);
            }
            outbox.push(item);
        }

        let mut invite_ids = BTreeMap::new();
        let mut pending_invites = BTreeMap::new();
        for r in store.list(Kind::Invite).map_err(|_| ClientError::Storage)? {
            let invite = decode_invite_record(&r.payload)?;
            let id = invite.intro_queue.queue_id();
            invite_ids.insert(id, r.id);
            pending_invites.insert(id, invite);
        }
        let mut group_ids = BTreeMap::new();
        let mut groups = BTreeMap::new();
        for r in store.list(Kind::Group).map_err(|_| ClientError::Storage)? {
            let group = Group::decode(&r.payload).map_err(|_| ClientError::Storage)?;
            group_ids.insert(group.id, r.id);
            groups.insert(group.id, group);
        }
        let inbox = store.list(Kind::Inbox).map_err(|_| ClientError::Storage)?;

        let mut blocked_ids = BTreeMap::new();
        let mut blocked = BTreeMap::new();
        for r in store
            .list(Kind::Blocked)
            .map_err(|_| ClientError::Storage)?
        {
            if let Some(b) = manage::decode_blocked(&r.payload) {
                blocked_ids.insert(b.fingerprint, r.id);
                blocked.insert(b.fingerprint, b);
            }
        }
        let mut pin_id = None;
        let mut pin = None;
        if let Some(r) = store
            .list(Kind::Pin)
            .map_err(|_| ClientError::Storage)?
            .first()
        {
            pin = Some(
                void_store::vault::PinVerifier::decode(&r.payload)
                    .map_err(|_| ClientError::Storage)?,
            );
            pin_id = Some(r.id);
        }
        // A contact with no session is one restored from a recovery file and
        // not yet reconnected (D-047). Kept, unless they were blocked since.
        let dormant: BTreeMap<[u8; 32], Contact> = contacts_by_fp
            .into_iter()
            .filter(|(fp, _)| !blocked.contains_key(fp))
            .collect();

        let mut mailboxes_id = None;
        let mut mailboxes = lanes_engine::Mailboxes::default();
        if let Some(r) = store
            .list(Kind::Mailboxes)
            .map_err(|_| ClientError::Storage)?
            .first()
        {
            if let Some(m) = lanes_engine::Mailboxes::decode(&r.payload) {
                mailboxes = m;
            }
            mailboxes_id = Some(r.id);
        }

        let mut engine = Engine::new(identity, settings, transport, mode, now_ms)?;
        engine.mailboxes = mailboxes;
        engine.blocked = blocked;
        engine.pin = pin;
        engine.dormant = dormant;
        engine.sessions = sessions;
        engine.outbox = outbox;
        engine.pending_invites = pending_invites;
        engine.groups = groups;
        let mut persisted = Persisted::new(store, settings_id);
        persisted.contacts = contact_ids;
        persisted.sessions = session_ids;
        persisted.queues = queue_ids;
        persisted.outgoing_messages = outgoing_messages;
        persisted.invites = invite_ids;
        persisted.groups = group_ids;
        persisted.blocked = blocked_ids;
        persisted.pin = pin_id;
        persisted.mailboxes = mailboxes_id;
        engine.persisted = Some(persisted);

        engine.refeed_inbox(inbox, now_ms);
        engine.run_retention_sweep(now_ms / 1000)?;
        Ok(engine)
    }

    /// Whether a store is attached and being kept in sync.
    #[must_use]
    pub fn is_persisted(&self) -> bool {
        self.persisted.is_some()
    }

    /// Delete every expired message and outbox item (FR-STOR-04). A no-op if
    /// no store is attached. Called once on [`Engine::restore`] and
    /// periodically by [`Engine::tick`].
    pub fn run_retention_sweep(&mut self, now: u64) -> ClientResult<usize> {
        match &mut self.persisted {
            Some(p) => p.store.sweep_expired(now).map_err(|_| ClientError::Storage),
            None => Ok(0),
        }
    }

    /// The second half of duress destruction (FR-STOR-02), after the platform
    /// layer has already destroyed the hardware vault key.
    ///
    /// The vault key is what makes destruction *irreversible* — losing it
    /// makes every byte of the database permanently undecryptable, whether or
    /// not this method runs at all. What this method does is defence in
    /// depth and RAM hygiene: it erases the store's backing bytes so a
    /// forensic tool does not find intact ciphertext sitting next to an
    /// unrecoverable key, and it clears every session, contact, and queued
    /// message this process is holding, so nothing survives in memory for a
    /// tool that can read a live process to find.
    ///
    /// Always succeeds at the in-memory wipe, even if the store erase fails
    /// (a failed disk write must not leave old conversations reachable in
    /// RAM) — matching [`void_store::db::Database::destroy`]'s own
    /// "erase what we can, drop the rest regardless" contract.
    pub fn duress_destroy(&mut self) -> ClientResult<()> {
        self.sessions.clear();
        self.outbox.clear();
        self.pending_invites.clear();
        self.contact_events.clear();
        self.fetches.clear();
        // Calls hold media secrets, and a pending event can hold a copy.
        self.calls.clear();
        self.call_events.clear();
        self.groups.clear();
        self.seen_posts.clear();
        self.seen_records.clear();
        self.blocked.clear();
        self.dormant.clear();
        self.pin = None;
        self.lanes.clear();
        self.mailboxes = lanes_engine::Mailboxes::default();
        self.epochs_emptied.clear();
        self.covers_emptied.clear();
        // The identity's secret keys are what would let this process go on
        // acting as the user. Replacing them drops the real ones, which wipe
        // themselves; the stand-in is derived from fixed zero seeds and belongs
        // to nobody. Nothing should use this engine after duress — the platform
        // frees it and shows a first-run screen — but anything that does acts
        // as no one.
        self.identity = Identity::from_seeds(&[0u8; 32], &[0u8; 32], &[0u8; 32]);
        // The name the user put on invitations, and the relay they used.
        self.settings = Settings::default();
        self.relay = None;

        // Dropped once destroyed, so no later call writes to a store that is
        // gone, and whatever key material the store holds is released.
        match self.persisted.take() {
            Some(mut p) => p.store.destroy().map_err(|_| ClientError::Storage),
            None => Ok(()),
        }
    }

    /// Write (insert or update) every persisted record for one session, if a
    /// store is attached. Idempotent and safe to call after any mutation to
    /// the session, even one that touched only the contact or only the
    /// ratchet — the other two records are simply rewritten unchanged.
    fn persist_session(&mut self, fingerprint: [u8; 32]) -> ClientResult<()> {
        if self.persisted.is_none() {
            return Ok(());
        }
        let Some(session) = self.sessions.get(&fingerprint) else {
            return Ok(());
        };
        let contact_payload = session.contact.encode();
        let session_payload = encode_session_record(
            fingerprint,
            &session.established.ratchet,
            session.standby.as_ref(),
        );
        let queue_payload = encode_queue_record(
            fingerprint,
            &session.established.send_queue,
            &session.established.recv_queue,
        );

        let persisted = self.persisted.as_mut().expect("checked above");
        upsert(
            &mut *persisted.store,
            &mut persisted.contacts,
            fingerprint,
            Kind::Contact,
            &contact_payload,
        )?;
        upsert(
            &mut *persisted.store,
            &mut persisted.sessions,
            fingerprint,
            Kind::Session,
            &session_payload,
        )?;
        upsert(
            &mut *persisted.store,
            &mut persisted.queues,
            fingerprint,
            Kind::Queue,
            &queue_payload,
        )?;
        persisted.store.flush().map_err(|_| ClientError::Storage)
    }

    /// Remove every persisted record for one contact: its contact, session,
    /// and queue records, plus any outbox items still queued for it.
    fn forget_persisted(&mut self, fingerprint: &[u8; 32]) {
        let Some(persisted) = &mut self.persisted else {
            return;
        };
        for map in [
            &mut persisted.contacts,
            &mut persisted.sessions,
            &mut persisted.queues,
        ] {
            if let Some(id) = map.remove(fingerprint) {
                let _ = persisted.store.delete(id);
            }
        }
        let _ = persisted.store.flush();
    }

    /// Our own identity fingerprint, for display and comparison.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        self.identity.fingerprint()
    }

    /// Our public identity.
    #[must_use]
    pub fn identity_public(&self) -> &IdentityPublic {
        &self.identity.public
    }

    /// The current settings.
    #[must_use]
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Replace the settings.
    pub fn set_settings(&mut self, settings: Settings) {
        self.settings = settings;
        if let Some(persisted) = &mut self.persisted {
            let payload = self.settings.encode();
            let _ = persisted.store.update(persisted.settings_id, &payload);
            let _ = persisted.store.flush();
        }
    }

    /// Whether the engine is running with a transport that would be
    /// unacceptable in production. The UI must surface this permanently.
    #[must_use]
    pub fn is_insecure(&self) -> bool {
        !self.transport.kind().is_acceptable_for_production()
    }

    /// The transport in use.
    #[must_use]
    pub fn transport_kind(&self) -> TransportKind {
        self.transport.kind()
    }

    /// Replace the transport — the hook the platform layer uses once it has
    /// bootstrapped Tor and opened a circuit (`void-tor`'s `TorHandle::connect`
    /// hands back exactly what belongs here).
    ///
    /// An `Engine` starts with [`transport::NullTransport`], which reports
    /// [`TransportKind::Tor`] while carrying nothing, so that every send
    /// queues from the moment the engine exists rather than only after this
    /// is called (FR-TRANS-05). This method enforces the same rule
    /// [`Engine::new`] does at construction: in [`SecurityMode::Enforcing`], a
    /// transport that is not production-acceptable is refused rather than
    /// swapped in, so a bug that hands this a direct transport cannot
    /// silently downgrade an already-running engine.
    ///
    /// [`transport::NullTransport`]: crate::transport::NullTransport
    pub fn set_transport(&mut self, transport: Box<dyn Transport>) -> ClientResult<()> {
        if self.mode == SecurityMode::Enforcing && !transport.kind().is_acceptable_for_production()
        {
            return Err(ClientError::InsecureTransport);
        }
        self.transport = transport;
        // A new connection means the old circuits are gone too, or about to
        // be: every lane opens a fresh one (D-048).
        self.reset_lanes();
        Ok(())
    }

    /// Publish a prekey bundle that never expires, returning it with its intro
    /// queue. The lower-level half of [`Engine::create_invite`], for tests and
    /// the reference CLI, which render the bundle themselves.
    ///
    /// Each call allocates a fresh queue and a fresh one-time prekey, so two
    /// invitations handed to two people share nothing a relay could correlate.
    /// The engine polls the intro queue on its own schedule from then on; see
    /// [`Engine::take_contact_events`].
    pub fn create_bundle(
        &mut self,
        relay_hint: &[u8],
    ) -> ClientResult<(PrekeyBundle, QueueSecret)> {
        self.register_invite(relay_hint, u64::MAX, "", String::new(), None)
    }

    /// Allocate an intro queue and a signed bundle over it, and start waiting
    /// for someone to accept it.
    fn register_invite(
        &mut self,
        relay_hint: &[u8],
        forget_after: u64,
        contact_label: &str,
        link: String,
        drop_id: Option<QueueId>,
    ) -> ClientResult<(PrekeyBundle, QueueSecret)> {
        let intro_queue = QueueSecret::generate().map_err(|_| ClientError::Protocol)?;
        let (bundle, secrets) =
            PrekeyBundle::create(&self.identity, &intro_queue, relay_hint, true)
                .map_err(|_| ClientError::Protocol)?;
        let id = intro_queue.queue_id();
        let invite = PendingInvite {
            secrets,
            intro_queue: intro_queue.clone(),
            reassembler: Reassembler::new(INVITE_REASSEMBLY_SLOTS),
            forget_after,
            contact_label: String::from(truncate_utf8(contact_label, MAX_CONTACT_NAME_LEN)),
            link,
            drop_id,
        };
        // Written before the link exists, so there is no moment when someone
        // could accept an invitation this device would not remember after a
        // restart. An invitation that cannot be written is refused outright.
        if let Some(persisted) = &mut self.persisted {
            let mut payload = encode_invite_record(&invite);
            // Zero means "never expires" to the store's sweep.
            let expires_at = if forget_after == u64::MAX {
                0
            } else {
                forget_after
            };
            let written = persisted
                .store
                .insert(Kind::Invite, expires_at, &payload)
                .and_then(|record_id| {
                    persisted.invites.insert(id, record_id);
                    persisted.store.flush()
                });
            payload.zeroize();
            written.map_err(|_| ClientError::Storage)?;
        }
        self.pending_invites.insert(id, invite);
        Ok((bundle, intro_queue))
    }

    /// Forget an invitation: its secrets, its stored record, and any fragments
    /// of a handshake that had started to arrive for it.
    fn forget_invite(&mut self, id: &QueueId) -> bool {
        let existed = self.pending_invites.remove(id).is_some();
        // Stop uploading it, too: a withdrawn invitation's body has no business
        // reaching the relay after the fact.
        let owner = invite_upload_owner(id);
        let doomed: Vec<u64> = self
            .outbox
            .iter()
            .filter(|i| i.contact_fingerprint == owner)
            .filter_map(|i| i.persisted_id)
            .collect();
        self.outbox.retain(|i| i.contact_fingerprint != owner);
        if let Some(persisted) = &mut self.persisted {
            if let Some(record_id) = persisted.invites.remove(id) {
                let _ = persisted.store.delete(record_id);
            }
            for record_id in doomed {
                let _ = persisted.store.delete(record_id);
            }
        }
        self.drop_all_fragments(FragmentSource::Invite(*id));
        if let Some(persisted) = &mut self.persisted {
            let _ = persisted.store.flush();
        }
        existed
    }

    /// Keep a fragment whose message has not finished arriving.
    ///
    /// The relay deleted it when it handed it over, so until the rest of the
    /// message arrives this is the only copy. Without it, a restart between
    /// two retrievals lost every multi-record message in flight — including a
    /// handshake, which is thirteen records long and so almost always spans
    /// several. Expires when the relay would have expired the rest.
    fn stash_fragment(&mut self, source: FragmentSource, record: &Record, now: u64) {
        let Some(persisted) = &mut self.persisted else {
            return;
        };
        let Ok(mut bytes) = record.encode() else {
            return;
        };
        let mut payload = encode_inbox_record(source, &bytes);
        bytes.zeroize();
        if let Ok(record_id) = persisted.store.insert(
            Kind::Inbox,
            now.saturating_add(DEFAULT_TTL_SECONDS),
            &payload,
        ) {
            persisted
                .inbox
                .entry((source, record.message_id))
                .or_default()
                .push(record_id);
            persisted.inbox_dirty = true;
        }
        payload.zeroize();
    }

    /// Delete the stored fragments of one message that has now arrived in full,
    /// whether or not it turned out to decrypt.
    fn drop_fragments(&mut self, source: FragmentSource, message_id: u64) {
        let Some(persisted) = &mut self.persisted else {
            return;
        };
        if let Some(ids) = persisted.inbox.remove(&(source, message_id)) {
            for id in ids {
                let _ = persisted.store.delete(id);
            }
            persisted.inbox_dirty = true;
        }
    }

    /// Delete every stored fragment belonging to one reassembler.
    fn drop_all_fragments(&mut self, source: FragmentSource) {
        let Some(persisted) = &mut self.persisted else {
            return;
        };
        let keys: Vec<(FragmentSource, u64)> = persisted
            .inbox
            .keys()
            .filter(|(s, _)| *s == source)
            .copied()
            .collect();
        for key in keys {
            if let Some(ids) = persisted.inbox.remove(&key) {
                for id in ids {
                    let _ = persisted.store.delete(id);
                }
            }
            persisted.inbox_dirty = true;
        }
    }

    /// Write out any fragment changes made during a retrieval.
    fn flush_inbox(&mut self) {
        if let Some(persisted) = &mut self.persisted {
            if persisted.inbox_dirty {
                persisted.inbox_dirty = false;
                let _ = persisted.store.flush();
            }
        }
    }

    /// Put the fragments a previous run stored back into their reassemblers.
    ///
    /// Best effort by design: a fragment whose reassembler no longer exists
    /// (the contact was revoked, the invitation was accepted or expired), or
    /// that no longer decodes, is deleted rather than failing the restore. A
    /// message those fragments complete is processed exactly as if it had
    /// just arrived — which is only possible if the previous run stopped in
    /// the moment between receiving a message's last fragment and deleting its
    /// others, and then the ratchet refuses it as a replay, as it should.
    fn refeed_inbox(&mut self, stored: Vec<void_store::db::Record>, now_ms: u64) {
        for r in stored {
            let Some((source, record)) = decode_inbox_record(&r.payload) else {
                if let Some(persisted) = &mut self.persisted {
                    let _ = persisted.store.delete(r.id);
                }
                continue;
            };
            let pushed = match source {
                FragmentSource::Session(fp) => self
                    .sessions
                    .get_mut(&fp)
                    .map(|s| s.reassembler.push(&record)),
                FragmentSource::Invite(id) => self
                    .pending_invites
                    .get_mut(&id)
                    .map(|p| p.reassembler.push(&record)),
                FragmentSource::Standby(fp) => self
                    .sessions
                    .get_mut(&fp)
                    .and_then(|s| s.standby.as_mut())
                    .map(|s| s.reassembler.push(&record)),
                // Nothing is collecting it until its link is opened again;
                // `refeed_fetch` takes it from the store then.
                FragmentSource::Fetch(_) => Some(Ok(None)),
            };
            match pushed {
                Some(Ok(None)) => {
                    if let Some(persisted) = &mut self.persisted {
                        persisted
                            .inbox
                            .entry((source, record.message_id))
                            .or_default()
                            .push(r.id);
                    }
                }
                Some(Ok(Some(payload))) => {
                    if let Some(persisted) = &mut self.persisted {
                        let _ = persisted.store.delete(r.id);
                    }
                    match source {
                        FragmentSource::Session(fp) => {
                            let _ = self.process_session_payload(&fp, &payload, now_ms);
                        }
                        FragmentSource::Invite(id) => {
                            self.receive_invite_payload(&id, &payload, now_ms / 1000);
                        }
                        FragmentSource::Standby(fp) => {
                            let _ = self.process_standby_payload(&fp, &payload, now_ms);
                        }
                        FragmentSource::Fetch(_) => {}
                    }
                    self.drop_fragments(source, record.message_id);
                }
                None | Some(Err(_)) => {
                    if let Some(persisted) = &mut self.persisted {
                        let _ = persisted.store.delete(r.id);
                    }
                }
            }
        }
        if let Some(persisted) = &mut self.persisted {
            let _ = persisted.store.flush();
        }
    }

    /// Publish an invitation and return the link to share (FR-DISC-01,
    /// FR-DISC-02).
    ///
    /// The link is short — about 130 characters, one QR code — because the
    /// invitation itself is parked on the relay rather than carried in it (see
    /// [`ShortInvite`]). Parking it rides the ordinary outbox, one record per
    /// emission slot, so it is collectable about ten slots later;
    /// [`Engine::invite_upload_remaining`] says how far along it is, and
    /// whoever opens the link before then simply waits for it.
    ///
    /// `relay` is where it is parked — this engine's relay, as the platform
    /// addresses it. Empty means the one set with [`Engine::set_relay`].
    /// `my_label` travels inside the encrypted invitation and is shown to
    /// whoever opens it, so they know who it is from. `contact_label` never
    /// leaves this device: it becomes the name of whoever accepts, because an
    /// invitation is made for one person and whoever makes it knows who.
    ///
    /// Any number can be outstanding; each is forgotten
    /// [`INVITE_ACCEPT_GRACE_SECONDS`] after it expires.
    pub fn create_invite(
        &mut self,
        relay: &[u8],
        my_label: &str,
        contact_label: &str,
        now: u64,
        ttl_seconds: u64,
    ) -> ClientResult<CreatedInvite> {
        let relay = if relay.is_empty() {
            self.relay.clone().ok_or(ClientError::InvalidInvite)?
        } else {
            String::from(core::str::from_utf8(relay).map_err(|_| ClientError::InvalidInvite)?)
        };
        let short = ShortInvite::generate(&relay).map_err(|_| ClientError::InvalidInvite)?;
        let link = short.to_link();
        let drop = short.drop_queue();
        let forget_after = now
            .saturating_add(ttl_seconds)
            .saturating_add(INVITE_ACCEPT_GRACE_SECONDS);
        let (bundle, intro_queue) = self.register_invite(
            relay.as_bytes(),
            forget_after,
            contact_label,
            link.clone(),
            Some(drop.queue_id()),
        )?;
        let id = intro_queue.queue_id();

        let parked =
            match invite::create_with_key(&bundle, now, ttl_seconds, my_label, short.link_key()) {
                Ok(parked) => parked,
                Err(_) => {
                    self.forget_invite(&id);
                    return Err(ClientError::Protocol);
                }
            };
        let uploaded = new_message_id().and_then(|message_id| {
            self.enqueue(
                invite_upload_owner(&id),
                &drop.deposit_key(),
                &parked.ciphertext,
                message_id,
                None,
                false,
                None,
            )
        });
        if let Err(e) = uploaded {
            self.forget_invite(&id);
            return Err(e);
        }
        Ok(CreatedInvite { link, id })
    }

    /// Set the relay this engine reaches, as the platform addresses it (for
    /// example `"<onion>:<port>"`). Short invitations made here name it, and
    /// one opened here must name it too.
    pub fn set_relay(&mut self, relay: &str) {
        self.relay = Some(relay.to_ascii_lowercase());
    }

    /// The link of an outstanding invitation, so the app can show its code
    /// again. `None` once it is accepted, expired, or cancelled.
    #[must_use]
    pub fn invite_link(&self, id: &QueueId) -> Option<&str> {
        self.pending_invites
            .get(id)
            .map(|p| p.link.as_str())
            .filter(|l| !l.is_empty())
    }

    /// How many of an outstanding invitation's records are still waiting to be
    /// parked on the relay. Zero means whoever opens the link can collect it
    /// now; `None` means it is no longer outstanding.
    #[must_use]
    pub fn invite_upload_remaining(&self, id: &QueueId) -> Option<usize> {
        if !self.pending_invites.contains_key(id) {
            return None;
        }
        let owner = invite_upload_owner(id);
        Some(
            self.outbox
                .iter()
                .filter(|i| i.contact_fingerprint == owner)
                .count(),
        )
    }

    /// Open an invitation link someone gave us — scanned or pasted — and start
    /// collecting it.
    ///
    /// Returns an id naming this invitation in the [`ContactEvent::InviteReady`]
    /// or [`ContactEvent::InviteFailed`] that follows, and in
    /// [`Engine::confirm_invite`]. A full link carries everything, so it is
    /// ready at once. A short one is collected from the relay in the next
    /// emission slot (see `Scheduler::request_retrieval_next_slot`), or later
    /// if its maker is still uploading it.
    ///
    /// Nothing about the contact list changes until the user confirms.
    pub fn open_invite(&mut self, link: &str, now: u64) -> ClientResult<QueueId> {
        let link = link.trim();
        if invite::is_short_link(link) {
            let short = ShortInvite::from_link(link).map_err(|_| ClientError::InvalidInvite)?;
            if let Some(relay) = &self.relay {
                if relay != &short.relay {
                    return Err(ClientError::WrongRelay);
                }
            }
            let id = short.drop_queue().queue_id();
            // Collecting our own parked invitation would destroy it for the
            // person it was made for; the relay deletes as it hands over.
            if self.pending_invites.values().any(|p| p.drop_id == Some(id)) {
                return Err(ClientError::OwnInvite);
            }
            // Opening the same link twice keeps the first fetch and whatever it
            // has already collected; the relay will not hand those records over
            // a second time. A fetch that was cancelled, or lost to a restart,
            // starts from the fragments it had stored.
            let opened = match self.fetches.entry(id) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(PendingFetch {
                        short: Some(short),
                        reassembler: Reassembler::new(INVITE_REASSEMBLY_SLOTS),
                        give_up_after: now.saturating_add(INVITE_FETCH_TIMEOUT_SECONDS),
                        body: None,
                    });
                    true
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    let fetch = slot.get_mut();
                    match &fetch.body {
                        // Opened again while still waiting: wait the full
                        // time again.
                        None => {
                            fetch.give_up_after = now.saturating_add(INVITE_FETCH_TIMEOUT_SECONDS);
                        }
                        // Already collected: say so again, for a screen that
                        // was closed when it first was.
                        Some(body) => self.contact_events.push(ContactEvent::InviteReady {
                            fetch_id: id,
                            inviter_label: body.label.clone(),
                            inviter_fingerprint: body.bundle.identity.fingerprint(),
                        }),
                    }
                    false
                }
            };
            if opened {
                self.refeed_fetch(&id, now);
            }
            // Its lane is opened on the next tick and polled at once (D-048).
            Ok(id)
        } else {
            let parsed = Invite::from_link(link).map_err(|_| ClientError::InvalidInvite)?;
            let body = match invite::open(&parsed, now) {
                Ok(body) => body,
                Err(void_proto::ProtoError::Expired) => return Err(ClientError::InviteExpired),
                Err(_) => return Err(ClientError::InvalidInvite),
            };
            let id = rand::bytes16().map_err(|_| ClientError::Entropy)?;
            self.contact_events.push(ContactEvent::InviteReady {
                fetch_id: id,
                inviter_label: body.label.clone(),
                inviter_fingerprint: body.bundle.identity.fingerprint(),
            });
            self.fetches.insert(
                id,
                PendingFetch {
                    short: None,
                    reassembler: Reassembler::new(1),
                    give_up_after: body.expires_at,
                    body: Some(body),
                },
            );
            Ok(id)
        }
    }

    /// Connect using an invitation the engine reported ready. Returns the new
    /// contact's fingerprint.
    ///
    /// An empty `local_name` takes the name the invitation's maker put on it.
    /// `first_message` may be empty, to connect without saying anything yet.
    ///
    /// Refused with [`ClientError::AlreadyConnected`] when its maker is
    /// already a contact this side has heard from: connecting again replaces
    /// a session that works, so the app asks first and then calls
    /// [`Engine::confirm_invite_again`]. A contact this side has never heard
    /// from — the last attempt never got an answer — is connected again
    /// without asking; that is a retry, and what the user meant.
    pub fn confirm_invite(
        &mut self,
        fetch_id: &QueueId,
        local_name: &str,
        first_message: &str,
        now: u64,
    ) -> ClientResult<[u8; 32]> {
        self.confirm_fetched(fetch_id, local_name, first_message, now, false)
    }

    /// [`Engine::confirm_invite`] for someone who is already a contact, after
    /// the user has said to connect again — because the other person does
    /// not see them, for instance after reinstalling. The session it replaces
    /// is kept as a standby until the two ends agree (D-038), so a mistaken
    /// "connect again" costs nothing.
    pub fn confirm_invite_again(
        &mut self,
        fetch_id: &QueueId,
        local_name: &str,
        first_message: &str,
        now: u64,
    ) -> ClientResult<[u8; 32]> {
        self.confirm_fetched(fetch_id, local_name, first_message, now, true)
    }

    fn confirm_fetched(
        &mut self,
        fetch_id: &QueueId,
        local_name: &str,
        first_message: &str,
        now: u64,
        again: bool,
    ) -> ClientResult<[u8; 32]> {
        let body = self
            .fetches
            .get(fetch_id)
            .and_then(|f| f.body.clone())
            .ok_or(ClientError::NoSuchInvite)?;
        if now > body.expires_at {
            self.fetches.remove(fetch_id);
            self.drop_all_fragments(FragmentSource::Fetch(*fetch_id));
            return Err(ClientError::InviteExpired);
        }
        let name = if local_name.trim().is_empty()
            && !self
                .sessions
                .contains_key(&body.bundle.identity.fingerprint())
        {
            body.label.as_str()
        } else {
            local_name
        };
        let name = String::from(truncate_utf8(name, MAX_CONTACT_NAME_LEN));
        match self.initiate(&body.bundle, &name, first_message, now, again) {
            Ok(fingerprint) => {
                self.fetches.remove(fetch_id);
                self.drop_all_fragments(FragmentSource::Fetch(*fetch_id));
                if let Some(persisted) = &mut self.persisted {
                    let _ = persisted.store.flush();
                }
                Ok(fingerprint)
            }
            Err(e) => {
                // Nothing left to try with the user's own invitation. One from
                // a contact stays open, so the app can offer to connect again.
                if e == ClientError::OwnInvite {
                    self.fetches.remove(fetch_id);
                    self.drop_all_fragments(FragmentSource::Fetch(*fetch_id));
                }
                Err(e)
            }
        }
    }

    /// Stop waiting for an invitation the user opened. Returns whether it was
    /// still open.
    ///
    /// What was already collected of it stays stored until it expires, so
    /// opening the same link again resumes rather than waiting for records
    /// the relay no longer has.
    pub fn cancel_fetch(&mut self, fetch_id: &QueueId) -> bool {
        self.fetches.remove(fetch_id).is_some()
    }

    fn receive_fetch_deposit(
        &mut self,
        id: &QueueId,
        queue: &QueueSecret,
        deposit: &Deposit,
        now: u64,
    ) {
        let Ok(record) = envelope::open(&queue.deposit_key(), deposit) else {
            return;
        };
        if record.kind == RecordKind::Payload {
            // Every fragment, the last one included: the relay has deleted it,
            // and until the invitation is used this is the only copy. Someone
            // who cancels, scans the same code again, or whose phone restarts
            // picks up from here instead of waiting for records that are
            // gone.
            self.stash_fragment(FragmentSource::Fetch(*id), &record, now);
        }
        self.feed_fetch(id, &record, now);
    }

    /// Push one fragment of a parked invitation into its fetch, reporting the
    /// invitation ready — or unusable — if this completes it.
    fn feed_fetch(&mut self, id: &QueueId, record: &Record, now: u64) {
        let outcome = {
            let Some(fetch) = self.fetches.get_mut(id) else {
                return;
            };
            if fetch.body.is_some() {
                return;
            }
            let Ok(Some(ciphertext)) = fetch.reassembler.push(record) else {
                return;
            };
            let Some(short) = &fetch.short else {
                return;
            };
            short.open_parked(&ciphertext, now)
        };
        match outcome {
            Ok(body) => {
                self.contact_events.push(ContactEvent::InviteReady {
                    fetch_id: *id,
                    inviter_label: body.label.clone(),
                    inviter_fingerprint: body.bundle.identity.fingerprint(),
                });
                if let Some(fetch) = self.fetches.get_mut(id) {
                    fetch.give_up_after = body.expires_at;
                    fetch.body = Some(body);
                }
            }
            Err(e) => {
                self.fetches.remove(id);
                self.drop_all_fragments(FragmentSource::Fetch(*id));
                let reason = if e == void_proto::ProtoError::Expired {
                    InviteFailure::Expired
                } else {
                    InviteFailure::Invalid
                };
                self.contact_events.push(ContactEvent::InviteFailed {
                    fetch_id: *id,
                    reason,
                });
            }
        }
    }

    /// Feed a newly opened fetch whatever an earlier one already collected of
    /// the same invitation.
    fn refeed_fetch(&mut self, id: &QueueId, now: u64) {
        let stored: Vec<u64> = match &self.persisted {
            Some(p) => p
                .inbox
                .iter()
                .filter(|((source, _), _)| *source == FragmentSource::Fetch(*id))
                .flat_map(|(_, ids)| ids.iter().copied())
                .collect(),
            None => return,
        };
        for record_id in stored {
            let record = self
                .persisted
                .as_ref()
                .and_then(|p| p.store.get(record_id).ok().flatten())
                .and_then(|r| decode_inbox_record(&r.payload));
            if let Some((_, record)) = record {
                self.feed_fetch(id, &record, now);
            }
        }
    }

    /// Give up on opened invitations that never arrived, and forget ready ones
    /// the user never confirmed once they expire.
    fn expire_fetches(&mut self, now: u64) {
        let expired: Vec<(QueueId, bool)> = self
            .fetches
            .iter()
            .filter(|(_, f)| now > f.give_up_after)
            .map(|(id, f)| (*id, f.body.is_none()))
            .collect();
        for (id, still_waiting) in expired {
            self.fetches.remove(&id);
            if still_waiting {
                // What arrived is kept: its maker may come back online, and
                // scanning the code again then picks up where this left off.
                self.contact_events.push(ContactEvent::InviteFailed {
                    fetch_id: id,
                    reason: InviteFailure::TimedOut,
                });
            } else {
                // Collected, never confirmed, and now past its expiry.
                self.drop_all_fragments(FragmentSource::Fetch(id));
            }
        }
    }

    /// Withdraw an invitation. Returns whether it was still outstanding.
    ///
    /// The link keeps opening for whoever holds it — it is self-contained —
    /// but a handshake sent against it is never answered, because the secrets
    /// it needs are gone.
    pub fn cancel_invite(&mut self, id: &QueueId) -> bool {
        self.forget_invite(id)
    }

    /// Whether an invitation is still waiting to be accepted.
    #[must_use]
    pub fn has_pending_invite(&self, id: &QueueId) -> bool {
        self.pending_invites.contains_key(id)
    }

    /// Take everything that has happened to contacts and invitations since this
    /// was last called.
    ///
    /// Drained rather than read, like [`Engine::take_call_events`], so a
    /// platform layer polling on a timer cannot announce one contact twice.
    pub fn take_contact_events(&mut self) -> Vec<ContactEvent> {
        core::mem::take(&mut self.contact_events)
    }

    /// The contact record a new session with `identity` should carry.
    ///
    /// A fresh contact for a new identity. For one we already know — they
    /// started over with a new invitation from us — the fingerprint the user
    /// may have verified is unchanged, so the verification still holds, and so
    /// does the name they chose unless this handshake came with a new one.
    fn contact_for_new_session(&self, identity: IdentityPublic, name: &str, now: u64) -> Contact {
        let fingerprint = identity.fingerprint();
        // A contact restored from a recovery file reconnecting (D-047): the
        // same identity, so the same security code — what the user verified,
        // named and set for them still holds, the name included, since their
        // history is filed under it.
        if let Some(restored) = self.dormant.get(&fingerprint) {
            return restored.clone();
        }
        match self.sessions.get(&fingerprint) {
            Some(existing) => {
                let mut contact = existing.contact.clone();
                if !name.is_empty() {
                    contact.local_name = String::from(name);
                }
                contact
            }
            None => Contact::new(identity, name, now),
        }
    }

    /// Begin a conversation from a peer's bundle (the initiator side).
    ///
    /// Verifies the bundle's signature before deriving anything; a bundle that
    /// fails verification produces an error and no session.
    ///
    /// Refused with [`ClientError::AlreadyConnected`] if the peer is a contact
    /// this side has already heard from; see [`Engine::confirm_invite`].
    pub fn start_conversation(
        &mut self,
        bundle: &PrekeyBundle,
        local_name: &str,
        first_message: &str,
        now: u64,
    ) -> ClientResult<[u8; 32]> {
        self.initiate(bundle, local_name, first_message, now, false)
    }

    fn initiate(
        &mut self,
        bundle: &PrekeyBundle,
        local_name: &str,
        first_message: &str,
        now: u64,
        again: bool,
    ) -> ClientResult<[u8; 32]> {
        if !bundle.verify() {
            return Err(ClientError::UnverifiedBundle);
        }
        let fingerprint = bundle.identity.fingerprint();
        if fingerprint == self.fingerprint() {
            return Err(ClientError::OwnInvite);
        }
        if self.blocked.contains_key(&fingerprint) {
            return Err(ClientError::Blocked);
        }
        // Checked before anything is derived, so a refused rescan changes
        // nothing: not the existing session, not the outbox.
        let heard_from = self
            .sessions
            .get(&fingerprint)
            .map(|s| s.established.ratchet.has_received());
        if heard_from == Some(true) && !again {
            return Err(ClientError::AlreadyConnected);
        }

        let (initial, established, intro_deposit) = handshake::initiate(
            &self.identity,
            bundle,
            &Content::text(first_message).encode(),
        )
        .map_err(|_| ClientError::Protocol)?;

        let contact = self.contact_for_new_session(bundle.identity.clone(), local_name, now);
        self.install_session(fingerprint, contact, established, now);
        self.persist_session(fingerprint)?;

        // The handshake itself goes to the bundle's published introduction
        // queue. Everything after it goes to the derived steady-state queue,
        // which only the two of us can address.
        let message_id = new_message_id()?;
        // An empty first message is how someone connects without saying
        // anything yet; there is nothing to show in the history for it.
        let stored = if first_message.is_empty() {
            None
        } else {
            self.store_outgoing_message(fingerprint, first_message, now, message_id, None, None)
        };
        self.enqueue(
            fingerprint,
            &intro_deposit,
            &initial.encode(),
            message_id,
            stored,
            false,
            Some(WakeKind::Message),
        )?;
        Ok(fingerprint)
    }

    /// Make `established` the session this side sends on with `fingerprint`.
    ///
    /// A session already there is not dropped but kept as the standby
    /// (D-038): the other side may be using it, or may yet, and until the
    /// two ends settle, what arrives on it must still be read. A standby
    /// already there — a third session — is the one dropped.
    fn install_session(
        &mut self,
        fingerprint: [u8; 32],
        contact: Contact,
        established: Established,
        now: u64,
    ) {
        self.dormant.remove(&fingerprint);
        // A new session's mailboxes hold nothing from before today (D-048).
        self.mailboxes_start(fingerprint);
        let previous = self.sessions.remove(&fingerprint);
        let standby = previous.map(|old| Standby {
            established: old.established,
            reassembler: old.reassembler,
            keep_until: now.saturating_add(STANDBY_KEEP_SECONDS),
            retire_at: None,
            nudged: false,
        });
        if standby.is_some() {
            self.move_fragments_to_standby(fingerprint, false);
        }
        self.sessions.insert(
            fingerprint,
            Session {
                contact,
                established,
                reassembler: Reassembler::new(64),
                standby,
            },
        );
    }

    /// Re-label the stored fragments of a contact's two sessions after they
    /// changed places (D-038): the primary's become the standby's, and the
    /// standby's become the primary's when `swap`, or are dropped when it
    /// was replaced. Both kinds of record key on the fingerprint behind the
    /// same one-byte tag, so only the tag changes.
    fn move_fragments_to_standby(&mut self, fingerprint: [u8; 32], swap: bool) {
        let Some(persisted) = &mut self.persisted else {
            return;
        };
        let primary = FragmentSource::Session(fingerprint);
        let standby = FragmentSource::Standby(fingerprint);
        let keys: Vec<(FragmentSource, u64)> = persisted
            .inbox
            .keys()
            .filter(|(source, _)| *source == primary || *source == standby)
            .copied()
            .collect();
        let mut moved = Vec::new();
        for (source, message_id) in keys {
            let ids = persisted
                .inbox
                .remove(&(source, message_id))
                .unwrap_or_default();
            let target = if source == primary {
                standby
            } else if swap {
                primary
            } else {
                for id in ids {
                    let _ = persisted.store.delete(id);
                }
                continue;
            };
            for id in &ids {
                if let Ok(Some(record)) = persisted.store.get(*id) {
                    let mut payload = record.payload.clone();
                    if let (Some(tag), Some(_)) =
                        (payload.first_mut(), decode_inbox_record(&record.payload))
                    {
                        *tag = if target == standby { 4 } else { 1 };
                        let _ = persisted.store.update(*id, &payload);
                    }
                    payload.zeroize();
                }
            }
            moved.push(((target, message_id), ids));
        }
        for (key, ids) in moved {
            persisted.inbox.entry(key).or_default().extend(ids);
        }
        persisted.inbox_dirty = true;
    }

    /// Something decrypted on a contact's standby session (D-038): the other
    /// side has it and is using it. Settle on one of the two the way the
    /// other side will — the session with the lower id, unless the primary
    /// has never heard back at all, in which case the standby, which just
    /// did — and tell the other side which, with a confirmation on it.
    fn standby_heard(&mut self, fingerprint: &[u8; 32], now: u64) -> ClientResult<()> {
        let Some(session) = self.sessions.get_mut(fingerprint) else {
            return Ok(());
        };
        let Some(standby) = session.standby.as_mut() else {
            return Ok(());
        };
        let primary_heard = session.established.ratchet.has_received();
        let standby_lower = session_id(&standby.established) < session_id(&session.established);
        if !primary_heard || standby_lower {
            core::mem::swap(&mut session.established, &mut standby.established);
            core::mem::swap(&mut session.reassembler, &mut standby.reassembler);
            // The one stepped down from may yet be accepted, if it never was.
            standby.keep_until = now.saturating_add(STANDBY_KEEP_SECONDS);
            standby.retire_at = None;
            standby.nudged = true;
            self.move_fragments_to_standby(*fingerprint, true);
            self.persist_session(*fingerprint)?;
            // What just arrived on it came from the other side, so they have
            // the session this side now sends on: connected.
            self.contact_events.push(ContactEvent::Confirmed {
                contact_fingerprint: *fingerprint,
            });
            self.send_confirm(fingerprint)
        } else if !standby.nudged {
            standby.nudged = true;
            self.send_confirm(fingerprint)
        } else {
            Ok(())
        }
    }

    /// A confirmation arrived on the session this side sends on: the other
    /// side has it and sends on it too. Tell the app; and if that session is
    /// the one both ends settle on — the lower id, which nobody steps down
    /// from — the standby has served its purpose (D-038).
    ///
    /// It is not dropped yet. The other side queued anything it sent on the
    /// standby before this confirmation, and its outbox goes out in order, so
    /// all of that is already on the relay: the standby is collected once
    /// more, in full, and dropped after that — however long either phone was
    /// away in between. A standby never heard on is kept to its deadline
    /// regardless: its handshake may yet be accepted.
    fn primary_confirmed(&mut self, fingerprint: &[u8; 32], now: u64) -> ClientResult<()> {
        self.contact_events.push(ContactEvent::Confirmed {
            contact_fingerprint: *fingerprint,
        });
        let Some(session) = self.sessions.get_mut(fingerprint) else {
            return Ok(());
        };
        let primary_id = session_id(&session.established);
        let Some(standby) = session.standby.as_mut() else {
            return Ok(());
        };
        let settled = primary_id < session_id(&standby.established);
        if settled && standby.retire_at.is_none() && standby.established.ratchet.has_received() {
            standby.retire_at = Some(now);
            self.persist_session(*fingerprint)?;
        }
        Ok(())
    }

    /// The standby was just collected in full. If it was retiring, that was
    /// the collection it was waiting for: drop it.
    fn drop_retired_standby(&mut self, fingerprint: &[u8; 32]) {
        let retiring = self
            .sessions
            .get(fingerprint)
            .and_then(|s| s.standby.as_ref())
            .is_some_and(|b| b.retire_at.is_some());
        if retiring {
            if let Some(session) = self.sessions.get_mut(fingerprint) {
                session.standby = None;
            }
            self.drop_all_fragments(FragmentSource::Standby(*fingerprint));
            let _ = self.persist_session(*fingerprint);
        }
    }

    /// Drop standby sessions that are no longer needed (D-038). Called from
    /// the tick; cheap when there are none, which is nearly always.
    fn expire_standbys(&mut self, now: u64) {
        let done: Vec<[u8; 32]> = self
            .sessions
            .iter()
            .filter_map(|(fp, s)| {
                let standby = s.standby.as_ref()?;
                // Never heard on, and too old for its handshake to be
                // accepted now: the other side never had it.
                let abandoned =
                    now >= standby.keep_until && !standby.established.ratchet.has_received();
                // Heard on once, but no confirmation ever settled it — a
                // client from before confirmations existed. Long after any
                // straggler.
                let stale = now >= standby.keep_until.saturating_add(STANDBY_KEEP_SECONDS)
                    && s.established.ratchet.has_received();
                (abandoned || stale).then_some(*fp)
            })
            .collect();
        for fp in done {
            if let Some(session) = self.sessions.get_mut(&fp) {
                session.standby = None;
            }
            self.drop_all_fragments(FragmentSource::Standby(fp));
            let _ = self.persist_session(fp);
        }
    }

    /// Queue a confirmation on the session this side sends on (D-038). Not
    /// stored, not shown; one record on the ordinary schedule.
    fn send_confirm(&mut self, fingerprint: &[u8; 32]) -> ClientResult<()> {
        let clock = self.clock;
        let session = self
            .sessions
            .get_mut(fingerprint)
            .ok_or(ClientError::NoSuchContact)?;
        let payload = session
            .established
            .ratchet
            .encrypt(&Content::Confirm.encode())
            .map_err(|_| ClientError::Protocol)?
            .encode();
        let deposit_key = send_key(&session.established, clock);
        self.persist_session(*fingerprint)?;
        let message_id = new_message_id()?;
        self.enqueue(
            *fingerprint,
            &deposit_key,
            &payload,
            message_id,
            None,
            false,
            None,
        )
    }

    /// Accept a handshake delivered to one of our invitations (the responder
    /// side). Returns the peer's fingerprint and their first message.
    ///
    /// The engine calls this itself when a handshake reassembles on an intro
    /// queue during [`Engine::tick`], and reports the result through
    /// [`Engine::take_contact_events`]. It is public for the tests and the
    /// reference CLI, which collect a handshake by hand.
    ///
    /// ## Verify, then change state — never the other way round
    ///
    /// Anyone holding the link can deposit into the intro queue, so
    /// `initial_bytes` is a candidate, not a handshake. Every check runs first:
    /// decoding, the transcript signature, decryption of the first message, and
    /// that it is text. Only when all of them pass is the invitation consumed
    /// and a session created. A version that consumed the prekey secrets
    /// before checking let one junk deposit from anyone with the link destroy
    /// the invitation for the person it was meant for — the mistake D-021
    /// fixed in the ratchet, one layer up.
    pub fn accept_conversation(
        &mut self,
        invite_id: QueueId,
        initial_bytes: &[u8],
        now: u64,
    ) -> ClientResult<([u8; 32], String)> {
        let pending = self
            .pending_invites
            .get(&invite_id)
            .ok_or(ClientError::UnknownBundle)?;
        let initial = InitialMessage::decode(initial_bytes).map_err(|_| ClientError::Protocol)?;
        let (established, plaintext) =
            handshake::respond(&self.identity, &pending.secrets, &initial)
                .map_err(|_| ClientError::Protocol)?;
        // Framed like every other plaintext, even though the first message is
        // text by construction — one rule about what a plaintext is, with no
        // exceptions to remember, is the point.
        let text = match Content::decode(&plaintext).map_err(|_| ClientError::Protocol)? {
            Content::Text(t) => t,
            // A handshake's first message is text or nothing: a call or a file
            // from someone who is not yet a contact is not something to accept.
            _ => return Err(ClientError::Protocol),
        };

        // Someone this user blocked: refused, and the invitation is kept for
        // whoever it was meant for. They are not told.
        if self.blocked.contains_key(&initial.identity.fingerprint()) {
            return Err(ClientError::Blocked);
        }
        // Everything verified. Only now does anything change.
        let contact_label = pending.contact_label.clone();
        self.forget_invite(&invite_id);
        let fingerprint = initial.identity.fingerprint();
        let contact = self.contact_for_new_session(initial.identity.clone(), &contact_label, now);
        // Someone already a contact started over — or both of us scanned each
        // other's code at once. The session this replaces is kept as the
        // standby until the two ends settle (D-038).
        self.install_session(fingerprint, contact, established, now);
        self.persist_session(fingerprint)?;

        // An empty first message is how someone connects without saying
        // anything yet. It is not a message, so it is neither stored nor shown.
        if !text.is_empty() {
            self.store_incoming_message(fingerprint, &text, now, None, None);
        }
        // Tell them it arrived: until this does, the person who scanned only
        // knows their half was sent (D-038).
        self.send_confirm(&fingerprint)?;
        Ok((fingerprint, text))
    }

    /// Feed one intro-queue deposit into its invitation, accepting the
    /// handshake if this completes one.
    fn receive_invite_deposit(&mut self, id: &QueueId, deposit: &Deposit, now: u64) {
        let Some(pending) = self.pending_invites.get_mut(id) else {
            // Accepted earlier in this batch. Anything after it is a second
            // person using a single-use link, or a stranger's junk; either way
            // there is nothing left to answer it with.
            return;
        };
        let Ok(record) = envelope::open(&pending.intro_queue.deposit_key(), deposit) else {
            return;
        };
        // A record that will not reassemble is discarded on the same terms as
        // one that will not open (D-022). Strangers are expected here: this
        // queue's deposit key is in every copy of the link.
        match pending.reassembler.push(&record) {
            Ok(Some(payload)) => {
                self.receive_invite_payload(id, &payload, now);
                self.drop_fragments(FragmentSource::Invite(*id), record.message_id);
            }
            Ok(None) if record.kind == RecordKind::Payload => {
                self.stash_fragment(FragmentSource::Invite(*id), &record, now);
            }
            _ => {}
        }
    }

    /// Try to accept a complete intro-queue payload, reporting the new contact
    /// if it verifies.
    fn receive_invite_payload(&mut self, id: &QueueId, payload: &[u8], now: u64) {
        // A complete payload is a candidate, not a handshake.
        // `accept_conversation` verifies it before changing anything, so a
        // candidate that fails costs nothing but itself.
        if let Ok((fingerprint, first_message)) = self.accept_conversation(*id, payload, now) {
            let name = self
                .sessions
                .get(&fingerprint)
                .map(|s| s.contact.local_name.clone())
                .unwrap_or_default();
            self.contact_events.push(ContactEvent::Added {
                invite_id: *id,
                contact_fingerprint: fingerprint,
                name,
                first_message,
            });
        }
    }

    /// Forget every invitation past its expiry and grace period.
    fn expire_invites(&mut self, now: u64) {
        let expired: Vec<QueueId> = self
            .pending_invites
            .iter()
            .filter(|(_, p)| now > p.forget_after)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            self.forget_invite(&id);
            self.contact_events
                .push(ContactEvent::InviteExpired { invite_id: id });
        }
    }

    /// Send a message.
    ///
    /// Returns the local message id. The message is queued, not transmitted:
    /// transmission happens on the scheduler's constant-rate tick, so that the
    /// act of pressing send is not visible in the traffic timing.
    pub fn send(&mut self, fingerprint: &[u8; 32], text: &str, now: u64) -> ClientResult<u64> {
        if self.is_group(fingerprint) {
            return self.send_group_post(
                fingerprint,
                void_proto::group::PostContent::Text(text.to_string()),
                now,
            );
        }
        let clock = self.clock;
        let session = self
            .sessions
            .get_mut(fingerprint)
            .ok_or(ClientError::NoSuchContact)?;

        // FR-DISC-05, enforced once, here.
        if !session.contact.can_send() {
            return Err(ClientError::ContactKeyChanged);
        }

        let ratchet_message = session
            .established
            .ratchet
            .encrypt(&Content::text(text).encode())
            .map_err(|_| ClientError::Protocol)?;
        let payload = ratchet_message.encode();
        let deposit_key = send_key(&session.established, clock);

        // The ratchet just stepped, so the persisted session record is stale
        // the instant this returns — write it before anything can observe it.
        self.persist_session(*fingerprint)?;

        let message_id = new_message_id()?;
        let peer_ref = Some(void_proto::receipt::message_ref(&payload));
        let stored =
            self.store_outgoing_message(*fingerprint, text, now, message_id, None, peer_ref);
        self.enqueue(
            *fingerprint,
            &deposit_key,
            &payload,
            message_id,
            stored,
            false,
            Some(WakeKind::Message),
        )?;
        Ok(message_id)
    }

    /// Send a file whose sealed blob is already parked on the relay (D-032).
    ///
    /// The platform seals the file and uploads it first — over a circuit of
    /// its own, at the circuit's speed — and only then calls this, so the
    /// pointer can never reach the recipient before what it points at. What
    /// goes through the ratchet is the [`Attachment`]: the blob's token and
    /// key, its size, its name. One record, like any short message, and on the
    /// same constant-rate schedule.
    ///
    /// The key-change block applies exactly as it does to text: it is checked
    /// here, before anything is encrypted.
    pub fn send_attachment(
        &mut self,
        fingerprint: &[u8; 32],
        attachment: Attachment,
        now: u64,
    ) -> ClientResult<u64> {
        if self.is_group(fingerprint) {
            return self.send_group_post(
                fingerprint,
                void_proto::group::PostContent::Attachment(attachment),
                now,
            );
        }
        let clock = self.clock;
        let session = self
            .sessions
            .get_mut(fingerprint)
            .ok_or(ClientError::NoSuchContact)?;
        if !session.contact.can_send() {
            return Err(ClientError::ContactKeyChanged);
        }
        let mut plaintext = Content::Attachment(attachment.clone()).encode();
        let encrypted = session.established.ratchet.encrypt(&plaintext);
        plaintext.zeroize();
        let payload = encrypted.map_err(|_| ClientError::Protocol)?.encode();
        let deposit_key = send_key(&session.established, clock);
        self.persist_session(*fingerprint)?;

        let message_id = new_message_id()?;
        let caption = attachment.caption.clone();
        let peer_ref = Some(void_proto::receipt::message_ref(&payload));
        let stored = self.store_outgoing_message(
            *fingerprint,
            &caption,
            now,
            message_id,
            Some(attachment),
            peer_ref,
        );
        self.enqueue(
            *fingerprint,
            &deposit_key,
            &payload,
            message_id,
            stored,
            false,
            Some(WakeKind::Message),
        )?;
        Ok(message_id)
    }

    /// Queue a call signal to a contact.
    ///
    /// Goes out over exactly the same path as a text message — same ratchet,
    /// same fragmentation, same constant-rate scheduler — and is deliberately
    /// not stored in the message history, because a ringing phone is not a
    /// thing the user said.
    fn send_signal(&mut self, fingerprint: &[u8; 32], signal: CallSignal) -> ClientResult<u64> {
        let rings = matches!(signal, CallSignal::Offer(_));
        let clock = self.clock;
        let session = self
            .sessions
            .get_mut(fingerprint)
            .ok_or(ClientError::NoSuchContact)?;
        if !session.contact.can_send() {
            return Err(ClientError::ContactKeyChanged);
        }
        let ratchet_message = session
            .established
            .ratchet
            .encrypt(&Content::Call(signal).encode())
            .map_err(|_| ClientError::Protocol)?;
        let payload = ratchet_message.encode();
        let deposit_key = send_key(&session.established, clock);
        self.persist_session(*fingerprint)?;
        let message_id = new_message_id()?;
        // An offer rings the other phone; the rest of a call's signalling
        // needs no push, as both sides are awake for it.
        let wake = rings.then_some(WakeKind::Call);
        self.enqueue(
            *fingerprint,
            &deposit_key,
            &payload,
            message_id,
            None,
            true,
            wake,
        )?;
        Ok(message_id)
    }

    /// Place a call to a contact, given an onion service the platform layer has
    /// already published.
    ///
    /// The address is passed in rather than opened here because publishing a
    /// service needs Tor, and Tor lives outside this crate by D-009. The
    /// platform starts publishing the moment the user presses call; by the time
    /// this offer surfaces on the peer's next retrieval slot the descriptor has
    /// had several seconds to reach the HSDirs, so the ring delay and the
    /// publish delay overlap instead of adding up.
    ///
    /// Returns the call id and the media secret both ends derive keys from.
    pub fn place_call(
        &mut self,
        fingerprint: &[u8; 32],
        onion_address: &str,
        port: u16,
        video: bool,
        now: u64,
    ) -> ClientResult<ActiveCall> {
        // One call at a time, with anyone: there is one microphone, and the
        // other end of a second call would hear nothing.
        if !self.calls.is_empty() {
            return Err(ClientError::CallInProgress);
        }
        let offer =
            CallOffer::new(onion_address, port, now, video).map_err(|_| ClientError::Protocol)?;
        let active = ActiveCall {
            call_id: offer.call_id,
            media_secret: offer.media_secret,
            role: Role::Caller,
            peer: *fingerprint,
            onion_address: String::from(onion_address),
            port,
            video,
            answered: false,
            started_at: now,
            group: false,
        };
        self.send_signal(fingerprint, CallSignal::Offer(offer))?;
        self.calls.insert(*fingerprint, active.clone());
        Ok(active)
    }

    /// Add someone to the call this engine placed, making it a group call
    /// (D-053), given another onion service the platform has published for
    /// their leg. Only the one who placed the call can: the host carries
    /// everyone's media, so it is the hub every leg runs to.
    ///
    /// Up to [`MAX_GROUP_VOICE`] people on a voice call, [`MAX_GROUP_VIDEO`]
    /// on a video call, the host included. `CallFull` past that; `NoSuchCall`
    /// if this engine is not hosting a call; `CallInProgress` if they are on
    /// it already.
    pub fn add_to_call(
        &mut self,
        fingerprint: &[u8; 32],
        onion_address: &str,
        port: u16,
        now: u64,
    ) -> ClientResult<ActiveCall> {
        if self.calls.is_empty() || self.calls.values().any(|c| c.role != Role::Caller) {
            return Err(ClientError::NoSuchCall);
        }
        if self.calls.contains_key(fingerprint) {
            return Err(ClientError::CallInProgress);
        }
        if self.is_group(fingerprint) || !self.sessions.contains_key(fingerprint) {
            return Err(ClientError::NoSuchContact);
        }
        let video = self.calls.values().any(|c| c.video);
        let cap = if video {
            MAX_GROUP_VIDEO
        } else {
            MAX_GROUP_VOICE
        };
        // The host is one of the cap; every leg is another.
        if self.calls.len() + 1 >= cap {
            return Err(ClientError::CallFull);
        }
        let mut offer =
            CallOffer::new(onion_address, port, now, video).map_err(|_| ClientError::Protocol)?;
        offer.group = true;
        let active = ActiveCall {
            call_id: offer.call_id,
            media_secret: offer.media_secret,
            role: Role::Caller,
            peer: *fingerprint,
            onion_address: String::from(onion_address),
            port,
            video,
            answered: false,
            started_at: now,
            group: true,
        };
        self.send_signal(fingerprint, CallSignal::Offer(offer))?;
        for call in self.calls.values_mut() {
            call.group = true;
        }
        self.calls.insert(*fingerprint, active.clone());
        Ok(active)
    }

    /// How many more people this engine's call can take, its host included in
    /// the cap: 0 when it is not hosting one or it is full.
    #[must_use]
    pub fn call_room(&self) -> usize {
        if self.calls.is_empty() || self.calls.values().any(|c| c.role != Role::Caller) {
            return 0;
        }
        let video = self.calls.values().any(|c| c.video);
        let cap = if video {
            MAX_GROUP_VIDEO
        } else {
            MAX_GROUP_VOICE
        };
        cap.saturating_sub(self.calls.len() + 1)
    }

    /// Tell everyone answered on a group call this engine hosts who else is
    /// on it. Each is told the others, not themselves; names are this
    /// device's for them.
    fn send_rosters(&mut self) {
        if !self
            .calls
            .values()
            .any(|c| c.group && c.role == Role::Caller)
        {
            return;
        }
        let on: Vec<([u8; 32], [u8; 16])> = self
            .calls
            .values()
            .filter(|c| c.answered && c.role == Role::Caller)
            .map(|c| (c.peer, c.call_id))
            .collect();
        let names: Vec<([u8; 32], String)> = on
            .iter()
            .map(|(fp, _)| {
                let name = self
                    .sessions
                    .get(fp)
                    .map(|s| s.contact.local_name.clone())
                    .unwrap_or_default();
                (*fp, name)
            })
            .collect();
        for (fp, call_id) in &on {
            let members = names
                .iter()
                .filter(|(other, _)| other != fp)
                .map(|(other, name)| RosterEntry {
                    fingerprint: *other,
                    name: name.clone(),
                })
                .collect();
            let _ = self.send_signal(
                fp,
                CallSignal::Roster(CallRoster {
                    call_id: *call_id,
                    members,
                }),
            );
        }
    }

    /// Answer a call this engine reported as incoming.
    ///
    /// Returns what the platform layer needs to open the media connection: the
    /// address to dial and the secret to key it with.
    pub fn answer_call(&mut self, fingerprint: &[u8; 32]) -> ClientResult<ActiveCall> {
        let call = self
            .calls
            .get(fingerprint)
            .ok_or(ClientError::NoSuchCall)?
            .clone();
        if call.role != Role::Callee {
            return Err(ClientError::NoSuchCall);
        }
        self.send_signal(
            fingerprint,
            CallSignal::Answer(CallAnswer {
                call_id: call.call_id,
                accepted: true,
            }),
        )?;
        if let Some(c) = self.calls.get_mut(fingerprint) {
            c.answered = true;
        }
        Ok(call)
    }

    /// End a call — decline, hang up, or report a failure.
    ///
    /// Always clears local call state, even when the signal cannot be sent.
    /// A user who presses hang up has hung up; whether the peer hears about it
    /// is a delivery question, not a state question.
    pub fn end_call(&mut self, fingerprint: &[u8; 32], reason: EndReason) -> ClientResult<()> {
        let Some(call) = self.calls.remove(fingerprint) else {
            return Err(ClientError::NoSuchCall);
        };
        let sent = self
            .send_signal(
                fingerprint,
                CallSignal::End(CallEnd {
                    call_id: call.call_id,
                    reason,
                }),
            )
            .map(|_| ());
        if call.group && call.answered {
            self.send_rosters();
        }
        sent
    }

    /// The call in progress with this contact, if any.
    #[must_use]
    pub fn active_call(&self, fingerprint: &[u8; 32]) -> Option<&ActiveCall> {
        self.calls.get(fingerprint)
    }

    /// The platform layer's report that media for this contact's call has
    /// authenticated: the first frame sealed with the call's media secret
    /// arrived. For the caller that is the answer — only the callee can produce
    /// it — so the ring stops here instead of waiting a mailbox delay for the
    /// relayed `Answer`. Returns whether a call was waiting on it.
    pub fn mark_call_connected(&mut self, fingerprint: &[u8; 32]) -> bool {
        match self.calls.get_mut(fingerprint) {
            Some(call) => {
                let newly = !call.answered;
                call.answered = true;
                if newly && call.group {
                    self.send_rosters();
                }
                true
            }
            None => false,
        }
    }

    /// Give up on calls nobody answered: after [`RING_TIMEOUT_SECONDS`] of
    /// ringing for the callee, after [`CALLER_TIMEOUT_SECONDS`] of waiting for
    /// the caller.
    ///
    /// Both ends time out on their own, so a caller whose phone died mid-ring
    /// never leaves the other one ringing for good. Whichever end gives up also
    /// tells the other. Usually that is the callee, whose ring is shorter, and
    /// telling the caller spares them up to another two minutes of ringing into
    /// nothing.
    fn expire_calls(&mut self, now: u64) {
        let unanswered: Vec<([u8; 32], [u8; 16])> = self
            .calls
            .values()
            .filter(|c| {
                let limit = match c.role {
                    Role::Caller => CALLER_TIMEOUT_SECONDS,
                    Role::Callee => RING_TIMEOUT_SECONDS,
                };
                !c.answered && now.saturating_sub(c.started_at) > limit
            })
            .map(|c| (c.peer, c.call_id))
            .collect();
        for (peer, call_id) in unanswered {
            self.calls.remove(&peer);
            let _ = self.send_signal(
                &peer,
                CallSignal::End(CallEnd {
                    call_id,
                    reason: EndReason::Missed,
                }),
            );
            self.call_events.push(CallEvent::Ended {
                contact_fingerprint: peer,
                call_id,
                reason: EndReason::Missed,
            });
        }
    }

    /// Fragment a payload, seal each fragment to `deposit_key`, and queue them.
    ///
    /// Sealing happens here rather than at transmission time so that the
    /// scheduler's tick does no cryptography — a tick must take the same
    /// observable time whether it carries a message or a dummy record, and
    /// encrypting inside the tick would break that.
    #[allow(clippy::too_many_arguments)]
    fn enqueue(
        &mut self,
        fingerprint: [u8; 32],
        deposit_key: &DepositKey,
        payload: &[u8],
        message_id: u64,
        stored_message_id: Option<u64>,
        signal: bool,
        wake: Option<WakeKind>,
    ) -> ClientResult<()> {
        let records = record::fragment(message_id, payload).map_err(|_| ClientError::Protocol)?;
        let last = records.len().saturating_sub(1);
        // A call signal goes ahead of every queued message fragment, behind any
        // signal already waiting. Still one record per slot — this changes
        // which record fills the next slot, never when a slot happens — but a
        // ring no longer waits behind a long message or a parked invitation.
        let start = if signal {
            self.outbox
                .iter()
                .position(|i| !i.signal)
                .unwrap_or(self.outbox.len())
        } else {
            self.outbox.len()
        };
        for (n, (position, rec)) in (start..).zip(&records).enumerate() {
            let deposit = envelope::seal(deposit_key, rec).map_err(|_| ClientError::Protocol)?;
            let mut item = OutboxItem {
                contact_fingerprint: fingerprint,
                deposit,
                message_id,
                attempts: 0,
                persisted_id: None,
                stored_message_id,
                signal,
                wake: if n == last { wake } else { None },
            };
            if !signal {
                if let Some(persisted) = &mut self.persisted {
                    let payload = encode_outbox_item(&item);
                    if let Ok(id) = persisted.store.insert(Kind::Outbox, 0, &payload) {
                        item.persisted_id = Some(id);
                    }
                }
            }
            self.outbox.insert(position, item);
        }
        if let Some(persisted) = &mut self.persisted {
            let _ = persisted.store.flush();
        }
        Ok(())
    }

    /// Store an outgoing message (NFR-REL-04) and remember which record backs
    /// it, so [`Engine::tick`] can move its delivery state to `Deposited`
    /// once every outbox fragment carrying it has actually landed. A no-op if
    /// no store is attached.
    fn store_outgoing_message(
        &mut self,
        fingerprint: [u8; 32],
        text: &str,
        now: u64,
        message_id: u64,
        attachment: Option<Attachment>,
        peer_ref: Option<void_proto::receipt::MessageRef>,
    ) -> Option<u64> {
        self.persisted.as_ref()?;
        let expiry = self.message_expiry(&fingerprint, now);
        let mut msg = self.stored_message(fingerprint, text, Direction::Outgoing, now);
        msg.attachment = attachment;
        msg.peer_ref = peer_ref;
        let mut payload = msg.encode();
        let inserted = self
            .persisted
            .as_mut()
            .and_then(|p| p.store.insert(Kind::Message, expiry, &payload).ok());
        payload.zeroize();
        let id = inserted?;
        let persisted = self.persisted.as_mut()?;
        persisted.outgoing_messages.insert(message_id, id);
        let _ = persisted.store.flush();
        Some(id)
    }

    /// Store an incoming message (NFR-REL-04). A no-op if no store is
    /// attached.
    fn store_incoming_message(
        &mut self,
        fingerprint: [u8; 32],
        text: &str,
        now: u64,
        attachment: Option<Attachment>,
        peer_ref: Option<void_proto::receipt::MessageRef>,
    ) {
        if self.persisted.is_none() {
            return;
        }
        let expiry = self.message_expiry(&fingerprint, now);
        let mut msg = self.stored_message(fingerprint, text, Direction::Incoming, now);
        msg.attachment = attachment;
        msg.peer_ref = peer_ref;
        let mut payload = msg.encode();
        let persisted = self.persisted.as_mut().expect("checked above");
        let _ = persisted.store.insert(Kind::Message, expiry, &payload);
        payload.zeroize();
        let _ = persisted.store.flush();
    }

    /// Called once an outbox item has left the outbox, successfully
    /// deposited. If it was the last fragment of its message, moves that
    /// message's stored delivery state to `Deposited`.
    fn on_outbox_item_deposited(&mut self, removed: &OutboxItem) {
        let Some(persisted) = &mut self.persisted else {
            return;
        };
        if let Some(id) = removed.persisted_id {
            let _ = persisted.store.delete(id);
        }
        let message_id = removed.message_id;
        let still_pending = self.outbox.iter().any(|i| i.message_id == message_id);
        if still_pending {
            let _ = persisted.store.flush();
            return;
        }
        if let Some(record_id) = persisted.outgoing_messages.remove(&message_id) {
            // A group message goes out as one copy per member, each under its
            // own message id but all for one stored record: "Sent" once the
            // last of them has landed.
            if persisted
                .outgoing_messages
                .values()
                .any(|r| *r == record_id)
            {
                let _ = persisted.store.flush();
                return;
            }
            if let Ok(Some(record)) = persisted.store.get(record_id) {
                if let Ok(mut msg) = StoredMessage::decode(&record.payload) {
                    msg.delivery = DeliveryState::Deposited;
                    let _ = persisted.store.update(record_id, &msg.encode());
                }
            }
        }
        let _ = persisted.store.flush();
    }

    /// Advance the scheduler by one tick.
    ///
    /// Returns what happened, so the caller (and tests) can observe the traffic
    /// shape. Errors from the transport are **not** propagated as failures of
    /// the tick: a transport failure means "queue and retry", which is
    /// FR-TRANS-05, and it is reported through [`TickOutcome::Offline`].
    pub fn tick(&mut self, now_ms: u64) -> ClientResult<TickOutcome> {
        let now = now_ms / 1000;
        self.clock = self.clock.max(now);
        self.expire_invites(now);
        self.expire_fetches(now);
        self.expire_calls(now);
        self.expire_standbys(now);

        // FR-STOR-04's periodic sweep, once a minute. What it deletes, a
        // history on screen should stop showing.
        if now.saturating_sub(self.last_sweep) >= 60 {
            self.last_sweep = now;
            if self.run_retention_sweep(now).unwrap_or(0) > 0 {
                self.contact_events.push(ContactEvent::HistoryChanged);
            }
        }

        let connected = self.transport.is_connected();
        self.scheduler.set_connected(connected, now_ms);
        if !connected {
            // Nothing is emitted while disconnected, and the caller is told so
            // plainly rather than handed a `Waiting` indistinguishable from an
            // idle connection. The platform layer shows the offline state from
            // this, and decides from it when to re-attach Tor.
            return Ok(TickOutcome::Offline);
        }

        // Collection (D-048): every lane due is polled — on its own thread
        // and circuit in the apps, inline here for tests — and what the lanes
        // found is processed. Independent of the send slot below.
        self.collected_this_tick = false;
        let (received, lane_error) = self.run_lanes(now_ms);
        self.flush_inbox();
        self.send_delivered_receipts();
        self.register_push_if_due(now);
        if lane_error.is_some() && received.is_empty() {
            return Ok(TickOutcome::Offline);
        }

        let has_work = !self.outbox.is_empty();
        let sent = match self.scheduler.poll(now_ms, has_work)? {
            Action::Wait(d) => TickOutcome::Waiting(d),
            Action::SendPadding => self.send_cover(now_ms)?,
            Action::SendPayload => self.send_first_in_outbox()?,
        };
        // A record collected this tick — a message, or a piece of a
        // handshake or invitation — is reported, as a retrieval always was.
        if received.is_empty() && !self.collected_this_tick {
            Ok(sent)
        } else {
            Ok(TickOutcome::Retrieved(received))
        }
    }

    /// Deposit the outbox's first item, in this send slot.
    fn send_first_in_outbox(&mut self) -> ClientResult<TickOutcome> {
        {
            {
                let Some(deposit) = self.current_deposit(0) else {
                    return Ok(TickOutcome::SentPadding);
                };
                let Some(item) = self.outbox.first().cloned() else {
                    return Ok(TickOutcome::SentPadding);
                };
                let frame = match item.wake {
                    // D-052: ask the relay to wake the reader's phone.
                    Some(kind) => {
                        let mut body = vec![kind.to_byte()];
                        body.extend_from_slice(&deposit.encode());
                        Frame::new(FrameType::DepositWake, body)
                    }
                    None => Frame::new(FrameType::Deposit, deposit.encode()),
                };
                match self.transport.exchange(&frame) {
                    Ok(resp) if resp.kind == FrameType::Ack => {
                        let removed = self.outbox.remove(0);
                        self.on_outbox_item_deposited(&removed);
                        Ok(TickOutcome::Deposited(item.message_id))
                    }
                    Ok(_) => {
                        // Refused. The relay says no more than that — a reason
                        // would be an oracle — and its reasons, one queue's
                        // deposit rate or capacity, pass. So keep it, and retry
                        // it, but behind everything else waiting: retried at
                        // the head, one queue's refusals held up every other
                        // contact's messages, one wasted slot at a time.
                        // Retrying costs nothing observable; the slot carries a
                        // frame either way.
                        let mut refused = self.outbox.remove(0);
                        refused.attempts += 1;
                        let back = if refused.signal {
                            self.outbox
                                .iter()
                                .position(|i| !i.signal)
                                .unwrap_or(self.outbox.len())
                        } else {
                            self.outbox.len()
                        };
                        self.outbox.insert(back, refused);
                        Ok(TickOutcome::Refused(item.message_id))
                    }
                    Err(_) => {
                        if let Some(first) = self.outbox.first_mut() {
                            first.attempts += 1;
                        }
                        Ok(TickOutcome::Offline)
                    }
                }
            }
        }
    }

    /// Rewrite the stored copy of an outbox item whose deposit changed
    /// (resealed for a new day's mailbox, D-048).
    pub(crate) fn repersist_outbox_item(&mut self, index: usize) {
        let Some(item) = self.outbox.get(index) else {
            return;
        };
        let (Some(id), payload) = (item.persisted_id, encode_outbox_item(item)) else {
            return;
        };
        if let Some(persisted) = &mut self.persisted {
            let _ = persisted.store.update(id, &payload);
            let _ = persisted.store.flush();
        }
    }

    /// Open, reassemble, and decrypt one deposit from a session's queue.
    ///
    /// Returns the text if this completed a text message. A call signal is
    /// folded into call state here and never returned: a ringing phone is not
    /// something the contact said. Anything that does not open, reassemble,
    /// or decrypt is discarded without a distinguishable response — it is
    /// corruption or an attacker probing, and neither deserves one.
    fn receive_session_deposit(
        &mut self,
        fingerprint: &[u8; 32],
        key: &DepositKey,
        deposit: &Deposit,
        now_ms: u64,
    ) -> ClientResult<Option<ReceivedMessage>> {
        let Some(session) = self.sessions.get_mut(fingerprint) else {
            return Ok(None);
        };
        let Ok(record) = envelope::open(key, deposit) else {
            return Ok(None);
        };
        // A record that will not reassemble is discarded, not fatal. A relay
        // redelivering one fragment of an old message must not be able to end
        // the collection, or it ends the conversation (D-022).
        match session.reassembler.push(&record) {
            Ok(Some(payload)) => {
                let result = self.process_session_payload(fingerprint, &payload, now_ms);
                self.drop_fragments(FragmentSource::Session(*fingerprint), record.message_id);
                result
            }
            Ok(None) if record.kind == RecordKind::Payload => {
                self.stash_fragment(
                    FragmentSource::Session(*fingerprint),
                    &record,
                    now_ms / 1000,
                );
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    /// Hand one deposit from a contact's queues to whichever of their
    /// sessions it belongs to, by the queue it came from — not by which one
    /// is the primary at the moment: a confirmation partway through a batch
    /// can swap the two (D-038), and the rest of that batch still belongs to
    /// the session whose queue it was collected from.
    /// A record from one of a contact's day mailboxes (D-048): `queue` is
    /// the mailbox it came from, `epoch` its day. Which session it belongs to
    /// is decided now, from the sessions as they are — the primary and the
    /// standby can change places while a lane is open (D-038).
    fn receive_contact_deposit(
        &mut self,
        fingerprint: &[u8; 32],
        epoch: u64,
        queue: &QueueSecret,
        deposit: &Deposit,
        now_ms: u64,
    ) -> ClientResult<Option<ReceivedMessage>> {
        let standby = match self.sessions.get(fingerprint) {
            None => return Ok(None),
            Some(s) if s.established.recv_queue.for_epoch(epoch).queue_id() == deposit.queue_id => {
                false
            }
            Some(s)
                if s.standby.as_ref().is_some_and(|b| {
                    b.established.recv_queue.for_epoch(epoch).queue_id() == deposit.queue_id
                }) =>
            {
                true
            }
            Some(_) => return Ok(None),
        };
        let key = queue.deposit_key();
        if standby {
            self.receive_standby_deposit(fingerprint, &key, deposit, now_ms)
        } else {
            self.receive_session_deposit(fingerprint, &key, deposit, now_ms)
        }
    }

    /// Open, reassemble, and decrypt one deposit from a contact's standby
    /// session (D-038). Delivered exactly as one from the primary would be:
    /// what the other side says is theirs to say, whichever session it came
    /// on.
    fn receive_standby_deposit(
        &mut self,
        fingerprint: &[u8; 32],
        key: &DepositKey,
        deposit: &Deposit,
        now_ms: u64,
    ) -> ClientResult<Option<ReceivedMessage>> {
        let Some(standby) = self
            .sessions
            .get_mut(fingerprint)
            .and_then(|s| s.standby.as_mut())
        else {
            return Ok(None);
        };
        let Ok(record) = envelope::open(key, deposit) else {
            return Ok(None);
        };
        match standby.reassembler.push(&record) {
            Ok(Some(payload)) => {
                let result = self.process_standby_payload(fingerprint, &payload, now_ms);
                self.drop_fragments(FragmentSource::Standby(*fingerprint), record.message_id);
                result
            }
            Ok(None) if record.kind == RecordKind::Payload => {
                self.stash_fragment(
                    FragmentSource::Standby(*fingerprint),
                    &record,
                    now_ms / 1000,
                );
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    /// Decrypt one complete payload from a standby session, deliver it, and
    /// settle which session to keep.
    fn process_standby_payload(
        &mut self,
        fingerprint: &[u8; 32],
        payload: &[u8],
        now_ms: u64,
    ) -> ClientResult<Option<ReceivedMessage>> {
        let decrypted = {
            let Some(standby) = self
                .sessions
                .get_mut(fingerprint)
                .and_then(|s| s.standby.as_mut())
            else {
                return Ok(None);
            };
            let Ok(ratchet_message) = RatchetMessage::decode(payload) else {
                return Ok(None);
            };
            let Ok(plaintext) = standby.established.ratchet.decrypt(&ratchet_message) else {
                return Ok(None);
            };
            Content::decode(&plaintext).ok()
        };
        self.persist_session(*fingerprint)?;
        let peer_ref = void_proto::receipt::message_ref(payload);
        let delivered = match decrypted {
            // A confirmation on the standby is what `standby_heard` acts on.
            Some(Content::Confirm) => None,
            other => self.deliver_content(fingerprint, other, Some(peer_ref), now_ms)?,
        };
        self.standby_heard(fingerprint, now_ms / 1000)?;
        Ok(delivered)
    }

    /// Decrypt and act on one complete payload from a session's queue.
    fn process_session_payload(
        &mut self,
        fingerprint: &[u8; 32],
        payload: &[u8],
        now_ms: u64,
    ) -> ClientResult<Option<ReceivedMessage>> {
        let decrypted = {
            let Some(session) = self.sessions.get_mut(fingerprint) else {
                return Ok(None);
            };
            let Ok(ratchet_message) = RatchetMessage::decode(payload) else {
                return Ok(None);
            };
            let Ok(plaintext) = session.established.ratchet.decrypt(&ratchet_message) else {
                return Ok(None);
            };
            Content::decode(&plaintext).ok()
        };
        // The ratchet mutated its state (and, for a new chain, its skipped-key
        // map) at the moment this authenticated, and only then — persist it,
        // whether or not the plaintext turns out to parse.
        self.persist_session(*fingerprint)?;
        if decrypted == Some(Content::Confirm) {
            self.primary_confirmed(fingerprint, now_ms / 1000)?;
            return Ok(None);
        }
        let peer_ref = void_proto::receipt::message_ref(payload);
        self.deliver_content(fingerprint, decrypted, Some(peer_ref), now_ms)
    }

    /// Act on decrypted content from a contact: store and return a message,
    /// fold a call signal into call state, or hand a group message on.
    fn deliver_content(
        &mut self,
        fingerprint: &[u8; 32],
        decrypted: Option<Content>,
        peer_ref: Option<void_proto::receipt::MessageRef>,
        now_ms: u64,
    ) -> ClientResult<Option<ReceivedMessage>> {
        match decrypted {
            Some(Content::Text(text)) => {
                self.store_incoming_message(*fingerprint, &text, now_ms / 1000, None, peer_ref);
                self.note_delivered(fingerprint, peer_ref);
                Ok(Some(ReceivedMessage {
                    contact_fingerprint: *fingerprint,
                    text,
                    attachment: None,
                    author: None,
                }))
            }
            Some(Content::Attachment(attachment)) => {
                // Stored with its key, which is what turns the sealed copy the
                // platform fetches into the file. The text is the caption.
                let caption = attachment.caption.clone();
                self.store_incoming_message(
                    *fingerprint,
                    &caption,
                    now_ms / 1000,
                    Some(attachment.clone()),
                    peer_ref,
                );
                self.note_delivered(fingerprint, peer_ref);
                Ok(Some(ReceivedMessage {
                    contact_fingerprint: *fingerprint,
                    text: caption,
                    attachment: Some(attachment),
                    author: None,
                }))
            }
            Some(Content::Group(message)) => {
                self.receive_group_message(*fingerprint, message, now_ms / 1000)
            }
            Some(Content::Profile(picture)) => {
                self.receive_profile(*fingerprint, picture);
                Ok(None)
            }
            Some(Content::Timer(code)) => {
                self.receive_timer(fingerprint, code, now_ms / 1000);
                Ok(None)
            }
            Some(Content::Receipt(receipt)) => {
                self.receive_receipt(fingerprint, &receipt);
                Ok(None)
            }
            Some(Content::Call(signal)) => {
                // Signalling is never stored as a message and never shown in a
                // conversation. It changes call state and nothing else.
                if let Some(event) = self.apply_call_signal(*fingerprint, signal, now_ms / 1000) {
                    self.call_events.push(event);
                }
                Ok(None)
            }
            // Handled by the callers, which know which session it came on.
            Some(Content::Confirm) | None => Ok(None),
        }
    }

    /// Fold one received call signal into call state, returning what the UI
    /// should be told about it.
    ///
    /// Signals that do not name the call in progress are dropped. A contact
    /// can only have one call at a time, so a stale `End` from a call that
    /// already finished must not tear down the one that replaced it — which is
    /// exactly what would happen if this matched on the contact alone.
    fn apply_call_signal(
        &mut self,
        fingerprint: [u8; 32],
        signal: CallSignal,
        now: u64,
    ) -> Option<CallEvent> {
        match signal {
            CallSignal::Offer(offer) => {
                // Waited in the mailbox until its caller had long given up.
                // Report it; do not ring for nobody.
                if now.saturating_sub(offer.sent_at) > OFFER_MAX_AGE_SECONDS {
                    return Some(CallEvent::Missed {
                        contact_fingerprint: fingerprint,
                        call_id: offer.call_id,
                    });
                }
                if !self.calls.is_empty() {
                    // Already on a call, with them or anyone else. Tell the
                    // caller, rather than letting a second offer silently
                    // replace the first or leaving them ringing into nothing,
                    // and tell the user they missed it.
                    let _ = self.send_signal(
                        &fingerprint,
                        CallSignal::End(CallEnd {
                            call_id: offer.call_id,
                            reason: EndReason::Busy,
                        }),
                    );
                    return Some(CallEvent::Missed {
                        contact_fingerprint: fingerprint,
                        call_id: offer.call_id,
                    });
                }
                let call = ActiveCall {
                    call_id: offer.call_id,
                    media_secret: offer.media_secret,
                    role: Role::Callee,
                    peer: fingerprint,
                    onion_address: offer.onion_address.clone(),
                    port: offer.port,
                    video: offer.video,
                    answered: false,
                    // Rung from when it arrived here, not when it was sent: the
                    // callee gets the full ring whatever the mailbox delay was.
                    started_at: now,
                    group: offer.group,
                };
                self.calls.insert(fingerprint, call.clone());
                Some(CallEvent::Incoming(call))
            }
            CallSignal::Answer(answer) => {
                let call = self.calls.get_mut(&fingerprint)?;
                if call.call_id != answer.call_id || call.role != Role::Caller {
                    return None;
                }
                // Usually the callee's media got here first and the call is
                // already connected (`mark_call_connected`); then the relayed
                // answer is just confirmation, with nothing left to announce.
                if call.answered {
                    return None;
                }
                call.answered = true;
                let event = CallEvent::Answered(call.clone());
                if call.group {
                    self.send_rosters();
                }
                Some(event)
            }
            CallSignal::Roster(roster) => {
                // Only from the one whose call this engine answered: a call
                // they placed one-to-one becomes a group call when they add
                // someone, and this is how the first person learns it.
                let call = self.calls.get_mut(&fingerprint)?;
                if call.call_id != roster.call_id || call.role != Role::Callee {
                    return None;
                }
                call.group = true;
                Some(CallEvent::Roster {
                    contact_fingerprint: fingerprint,
                    call_id: roster.call_id,
                    members: roster
                        .members
                        .iter()
                        .map(|m| (m.fingerprint, m.name.clone()))
                        .collect(),
                })
            }
            CallSignal::End(end) => {
                let call = self.calls.get(&fingerprint)?;
                if call.call_id != end.call_id {
                    return None;
                }
                let was_group_leg = call.group && call.answered && call.role == Role::Caller;
                self.calls.remove(&fingerprint);
                if was_group_leg {
                    self.send_rosters();
                }
                Some(CallEvent::Ended {
                    contact_fingerprint: fingerprint,
                    call_id: end.call_id,
                    reason: end.reason,
                })
            }
        }
    }

    /// Take everything that has happened to calls since this was last called.
    ///
    /// Drained rather than read, so a platform layer polling on a timer cannot
    /// show the same incoming call twice.
    pub fn take_call_events(&mut self) -> Vec<CallEvent> {
        core::mem::take(&mut self.call_events)
    }

    /// Change the name this device shows for a contact. Never transmitted.
    pub fn rename_contact(&mut self, fingerprint: &[u8; 32], name: &str) -> ClientResult<()> {
        self.sessions
            .get_mut(fingerprint)
            .ok_or(ClientError::NoSuchContact)?
            .contact
            .local_name = String::from(truncate_utf8(name.trim(), MAX_CONTACT_NAME_LEN));
        self.persist_session(*fingerprint)
    }

    /// Set the name this user puts on invitations they make.
    pub fn set_invite_name(&mut self, name: &str) {
        let mut settings = self.settings.clone();
        settings.invite_name = String::from(invite::truncate_label(name.trim()));
        self.set_settings(settings);
    }

    /// Mark a contact verified after an out-of-band fingerprint comparison.
    pub fn mark_verified(&mut self, fingerprint: &[u8; 32]) -> ClientResult<()> {
        self.sessions
            .get_mut(fingerprint)
            .ok_or(ClientError::NoSuchContact)?
            .contact
            .mark_verified();
        self.persist_session(*fingerprint)
    }

    /// Record that a contact's identity key changed. Blocks sending.
    pub fn note_key_change(
        &mut self,
        fingerprint: &[u8; 32],
        new_identity: IdentityPublic,
    ) -> ClientResult<()> {
        self.sessions
            .get_mut(fingerprint)
            .ok_or(ClientError::NoSuchContact)?
            .contact
            .note_key_change(new_identity);
        self.persist_session(*fingerprint)
    }

    /// The user acknowledged a key change.
    pub fn acknowledge_key_change(&mut self, fingerprint: &[u8; 32]) -> ClientResult<()> {
        self.sessions
            .get_mut(fingerprint)
            .ok_or(ClientError::NoSuchContact)?
            .contact
            .acknowledge_key_change();
        self.persist_session(*fingerprint)
    }

    /// Revoke a contact (FR-ABUSE-02).
    ///
    /// Destroys the shared queues by forgetting the secrets. The revoked
    /// contact's future deposits go into a queue nobody collects, and they are
    /// not notified — telling them would be a channel, and a hostile contact
    /// learning they were cut off is itself information.
    pub fn revoke_contact(&mut self, fingerprint: &[u8; 32]) -> ClientResult<()> {
        self.sessions
            .remove(fingerprint)
            .ok_or(ClientError::NoSuchContact)?;
        let doomed_outbox: Vec<u64> = self
            .outbox
            .iter()
            .filter(|i| &i.contact_fingerprint == fingerprint)
            .filter_map(|i| i.persisted_id)
            .collect();
        self.outbox
            .retain(|i| &i.contact_fingerprint != fingerprint);
        self.drop_all_fragments(FragmentSource::Session(*fingerprint));
        self.forget_persisted(fingerprint);
        if let Some(persisted) = &mut self.persisted {
            for id in doomed_outbox {
                let _ = persisted.store.delete(id);
            }
            let _ = persisted.store.flush();
        }
        Ok(())
    }

    /// Rotate a flooded queue without losing the contact (FR-ABUSE-03).
    pub fn rotate_queue(&mut self, fingerprint: &[u8; 32]) -> ClientResult<QueueId> {
        let s = self
            .sessions
            .get_mut(fingerprint)
            .ok_or(ClientError::NoSuchContact)?;
        s.established.recv_queue = s.established.recv_queue.rotate();
        let id = s.established.recv_queue.queue_id();
        self.persist_session(*fingerprint)?;
        Ok(id)
    }

    /// Contacts, for the conversation list.
    #[must_use]
    pub fn contacts(&self) -> Vec<&Contact> {
        self.sessions.values().map(|s| &s.contact).collect()
    }

    /// A contact by fingerprint.
    #[must_use]
    pub fn contact(&self, fingerprint: &[u8; 32]) -> Option<&Contact> {
        self.sessions.get(fingerprint).map(|s| &s.contact)
    }

    /// The stored history with one contact, oldest first (NFR-REL-04).
    ///
    /// This is what a platform layer shows when it reopens a conversation after
    /// a restart. Empty when no store is attached. A record that fails to
    /// decode is skipped rather than failing the whole history: one damaged
    /// message must not hide every other one.
    pub fn messages(&self, fingerprint: &[u8; 32]) -> ClientResult<Vec<StoredMessage>> {
        let Some(persisted) = &self.persisted else {
            return Ok(Vec::new());
        };
        let records = persisted
            .store
            .list(Kind::Message)
            .map_err(|_| ClientError::Storage)?;
        Ok(records
            .iter()
            .filter_map(|r| StoredMessage::decode(&r.payload).ok())
            .filter(|m| &m.contact_fingerprint == fingerprint)
            .collect())
    }

    /// [`Engine::messages`], each with the id of the record that holds it —
    /// stable for as long as the message exists, so an interface can tell a
    /// message it already shows from a new one.
    pub fn messages_with_ids(
        &self,
        fingerprint: &[u8; 32],
    ) -> ClientResult<Vec<(u64, StoredMessage)>> {
        let Some(persisted) = &self.persisted else {
            return Ok(Vec::new());
        };
        let records = persisted
            .store
            .list(Kind::Message)
            .map_err(|_| ClientError::Storage)?;
        Ok(records
            .iter()
            .filter_map(|r| StoredMessage::decode(&r.payload).ok().map(|m| (r.id, m)))
            .filter(|(_, m)| &m.contact_fingerprint == fingerprint)
            .collect())
    }

    /// The stored attachment whose blob is `blob`, with the contact it was
    /// sent to or received from — what the platform needs to fetch it, or to
    /// open the copy it already has.
    #[must_use]
    pub fn attachment(&self, blob: &BlobId) -> Option<(Attachment, [u8; 32], Direction)> {
        let persisted = self.persisted.as_ref()?;
        let records = persisted.store.list(Kind::Message).ok()?;
        records.iter().find_map(|r| {
            let m = StoredMessage::decode(&r.payload).ok()?;
            let a = m.attachment.as_ref()?;
            (a.blob_id() == *blob).then(|| (a.clone(), m.contact_fingerprint, m.direction))
        })
    }

    /// Every blob a stored message still points at. Anything the platform
    /// holds that is not in here belongs to a message that expired, and its
    /// sealed copy can go.
    #[must_use]
    pub fn attachment_ids(&self) -> Vec<BlobId> {
        let Some(persisted) = &self.persisted else {
            return Vec::new();
        };
        let Ok(records) = persisted.store.list(Kind::Message) else {
            return Vec::new();
        };
        let mut ids: Vec<BlobId> = records
            .iter()
            .filter_map(|r| StoredMessage::decode(&r.payload).ok())
            .filter_map(|m| m.attachment.as_ref().map(Attachment::blob_id))
            .collect();
        // Profile pictures are not messages, and do not expire with them.
        ids.extend(self.profile_pictures().iter().map(|(_, p)| p.blob_id()));
        ids
    }

    /// How many messages are waiting to be sent.
    #[must_use]
    pub fn outbox_len(&self) -> usize {
        self.outbox.len()
    }

    /// How many records still wait to go out to one contact. Right after
    /// connecting with someone's invitation, that is the handshake leaving —
    /// about a dozen records, one per emission slot — which the app shows so
    /// nobody puts their phone away halfway through.
    #[must_use]
    pub fn pending_records_for(&self, fingerprint: &[u8; 32]) -> usize {
        self.outbox
            .iter()
            .filter(|i| &i.contact_fingerprint == fingerprint)
            .count()
    }

    /// For tests: a short description of the sessions with one contact —
    /// whether each has heard back, the first bytes of their ids, and when a
    /// standby goes.
    #[doc(hidden)]
    #[must_use]
    pub fn describe_sessions(&self, fingerprint: &[u8; 32]) -> String {
        let Some(s) = self.sessions.get(fingerprint) else {
            return String::from("none");
        };
        let id = |e: &Established| {
            let i = session_id(e);
            alloc_hex(&i[..3])
        };
        let mut out = format!(
            "primary {} heard={}",
            id(&s.established),
            s.established.ratchet.has_received()
        );
        if let Some(b) = &s.standby {
            out.push_str(&format!(
                " | standby {} heard={} retire={:?}",
                id(&b.established),
                b.established.ratchet.has_received(),
                b.retire_at
            ));
        }
        out
    }

    /// Whether anything from this contact has arrived on the session this side
    /// sends on. For someone who connected with a contact's invitation, that
    /// the contact has accepted the handshake: their confirmation (D-038), or
    /// any message, decrypted.
    #[must_use]
    pub fn has_heard_from(&self, fingerprint: &[u8; 32]) -> bool {
        self.sessions
            .get(fingerprint)
            .is_some_and(|s| s.established.ratchet.has_received())
    }

    /// Build a stored-message record for the local database.
    #[must_use]
    pub fn stored_message(
        &self,
        fingerprint: [u8; 32],
        text: &str,
        direction: Direction,
        now: u64,
    ) -> StoredMessage {
        let timer = self
            .sessions
            .get(&fingerprint)
            .map(|s| s.contact.timer)
            .unwrap_or_default();
        let _ = effective_expiry(self.settings.retention, timer, now);
        StoredMessage {
            contact_fingerprint: fingerprint,
            direction,
            timestamp: now,
            body: text.to_string(),
            delivery: match direction {
                Direction::Outgoing => DeliveryState::Queued,
                Direction::Incoming => DeliveryState::Received,
            },
            attachment: None,
            group_post: None,
            notice: false,
            peer_ref: None,
        }
    }

    /// The expiry a new message should be stored with.
    #[must_use]
    pub fn message_expiry(&self, fingerprint: &[u8; 32], now: u64) -> u64 {
        let timer = self
            .sessions
            .get(fingerprint)
            .map(|s| s.contact.timer)
            .unwrap_or_default();
        effective_expiry(self.settings.retention, timer, now)
    }

    /// The retention policy in force.
    #[must_use]
    pub fn retention(&self) -> RetentionPolicy {
        self.settings.retention
    }

    /// The security mode.
    #[must_use]
    pub fn mode(&self) -> SecurityMode {
        self.mode
    }

    /// Scheduler statistics, for the opt-in aggregate metrics in PRD §12.
    #[must_use]
    pub fn traffic_stats(&self) -> TrafficStats {
        TrafficStats {
            payload_records: self.scheduler.payload_count(),
            padding_records: self.scheduler.padding_count(),
            padding_bytes: self.scheduler.padding_bytes(),
        }
    }
}

/// What one scheduler tick did.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TickOutcome {
    /// Nothing due; sleep this long.
    Waiting(std::time::Duration),
    /// A cover-traffic record was emitted.
    SentPadding,
    /// A real record was deposited.
    Deposited(u64),
    /// The relay refused the deposit; it stays queued.
    Refused(u64),
    /// Records were collected.
    Retrieved(Vec<ReceivedMessage>),
    /// The transport is unavailable. Messages stay queued; Void does not fall
    /// back to a direct connection (FR-TRANS-05).
    Offline,
}

/// A decrypted incoming message.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ReceivedMessage {
    /// Who sent it.
    pub contact_fingerprint: [u8; 32],
    /// The text — for a file, its caption.
    pub text: String,
    /// The file it carries, if any: where its blob is parked and the key that
    /// opens it. Stored with the message, so the platform can fetch it later
    /// through [`Engine::attachment`].
    pub attachment: Option<Attachment>,
    /// For a group post, who wrote it; `contact_fingerprint` is then the
    /// group's id (D-035). `None` for a one-to-one message, and for a notice
    /// about a group — a member added, the group renamed — which carries
    /// the group's id too.
    pub author: Option<[u8; 32]>,
}

/// A call this engine is party to.
///
/// Carries everything the platform layer needs to open the media connection
/// and nothing it does not. The media secret lives here rather than being
/// re-derived, because it arrived inside a ratchet-encrypted offer and there
/// is nowhere else to get it from.
#[derive(Clone)]
pub struct ActiveCall {
    /// Identifies this call within the session.
    pub call_id: [u8; 16],
    /// Keys both directions of media. See `void_proto::call::MediaStream`.
    pub media_secret: [u8; 32],
    /// Which end this engine is.
    pub role: Role,
    /// The contact on the other end.
    pub peer: [u8; 32],
    /// The caller's onion service — dialled by the callee, published by the
    /// caller.
    pub onion_address: String,
    /// The virtual port that service listens on.
    pub port: u16,
    /// Whether this is a video call (`void_proto::call::MediaMode`).
    pub video: bool,
    /// Whether the call has been answered: for the callee, once they answer;
    /// for the caller, once the callee's media authenticates or their relayed
    /// answer arrives, whichever is first.
    pub answered: bool,
    /// Unix seconds when this end started ringing, for
    /// [`RING_TIMEOUT_SECONDS`] and [`CALLER_TIMEOUT_SECONDS`].
    pub started_at: u64,
    /// One leg of a group call (D-053). For the caller, set on every leg
    /// once a second person is added; for the callee, as the offer said.
    pub group: bool,
}

impl Drop for ActiveCall {
    fn drop(&mut self) {
        self.media_secret.zeroize();
    }
}

impl core::fmt::Debug for ActiveCall {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ActiveCall")
            .field("call_id", &self.call_id)
            .field("role", &self.role)
            .field("onion_address", &self.onion_address)
            .field("video", &self.video)
            .field("answered", &self.answered)
            .field("media_secret", &"<redacted>")
            .finish()
    }
}

/// Something that happened to a call, for the platform layer to react to.
#[derive(Clone, Debug)]
pub enum CallEvent {
    /// A contact is calling. The phone should ring.
    Incoming(ActiveCall),
    /// A call this engine placed was answered; open the media connection.
    Answered(ActiveCall),
    /// A contact called and it did not ring: the offer arrived too late to be
    /// live, or this device was already on a call. Show it as a missed call.
    Missed {
        /// Who called.
        contact_fingerprint: [u8; 32],
        /// Which call.
        call_id: [u8; 16],
    },
    /// Who else is on the group call with `contact_fingerprint`, its host
    /// (D-053). Replaces any earlier roster for the call.
    Roster {
        /// The host.
        contact_fingerprint: [u8; 32],
        /// Which call.
        call_id: [u8; 16],
        /// Everyone else on it: fingerprint, and the host's name for them.
        members: Vec<([u8; 32], String)>,
    },
    /// A call ended, from either side.
    Ended {
        /// Who the call was with.
        contact_fingerprint: [u8; 32],
        /// Which call.
        call_id: [u8; 16],
        /// Why.
        reason: EndReason,
    },
}

/// Local traffic statistics.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TrafficStats {
    /// Records carrying real payload.
    pub payload_records: u64,
    /// Cover-traffic records.
    pub padding_records: u64,
    /// Bytes of cover traffic.
    pub padding_bytes: u64,
}

/// Convenience: a session's trust state.
#[must_use]
pub fn trust_of(engine: &Engine, fingerprint: &[u8; 32]) -> Option<TrustState> {
    engine.contact(fingerprint).map(|c| c.trust)
}

/// Shared clock for tests that drive an engine and a relay together.
pub type SharedClock = Arc<Mutex<u64>>;
