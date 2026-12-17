//! The relay server: frame handling and the TCP listener.
//!
//! The handler is written as a pure function of (request frame, store, clock)
//! so that the whole protocol can be tested without a socket. The listener is a
//! thin wrapper around it.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use void_proto::push::{PushRegistration, WakeKind, MAX_MESSAGE_PUSH_DELAY_SECONDS};

use crate::blobs::BlobStore;
use crate::protocol::{
    BlobGet, BlobPut, Collect, Delivery, Frame, FrameType, Retrieve, FRAME_SIZE,
};
use crate::push::{PushRegistry, PushTarget};
use crate::store::{Config, QueueStore};
use crate::{RelayError, RelayResult};

/// Something that can deliver a push (D-052).
///
/// Abstracted so the relay core has no dependency on APNs, and so tests can
/// assert on what would have been sent. FR-NOTIF-01 requires the push carry
/// no sender, no preview, no queue id: the arguments here are where to send
/// it and whether it is a message or a call, which is the type-level
/// enforcement of that.
pub trait PushSender: Send + Sync {
    /// Wake `target` for a message or a call, after `delay_seconds`.
    /// Implementations must honour the delay rather than send at once, and
    /// must not block the caller.
    fn wake(&self, target: &PushTarget, kind: WakeKind, delay_seconds: u64);

    /// Tokens the push service said are gone since the last call, to forget.
    fn gone(&self) -> Vec<Vec<u8>> {
        Vec::new()
    }
}

/// A push sender that does nothing. The default: FR-NOTIF-04 makes push opt-in,
/// so a relay with no push configured is a valid deployment.
pub struct NoPush;

impl PushSender for NoPush {
    fn wake(&self, _target: &PushTarget, _kind: WakeKind, _delay_seconds: u64) {}
}

/// The relay.
///
/// Note what is **not** a field here: any verifier, registry, or key store.
/// Retrieval authority is checked intrinsically from the queue identifier and
/// the presented public key (`void_proto::queue::verify_retrieval_proof`), so a
/// seized relay yields no key material of any kind.
pub struct Relay {
    store: Mutex<QueueStore>,
    /// Attachments' sealed blobs, behind their own lock: a file streaming in
    /// must not hold up anyone's messages.
    blobs: Mutex<BlobStore>,
    push: Box<dyn PushSender>,
    /// Which phones to wake for which mailboxes (D-052).
    registrations: Mutex<PushRegistry>,
    shutdown: AtomicBool,
    /// Counts requests that may have changed what is held, so a caller
    /// keeping a snapshot (D-049) knows when to write one.
    changes: AtomicU64,
}

/// The first bytes of a relay snapshot (D-049), with its version.
const SNAPSHOT_MAGIC: &[u8; 8] = b"VOIDRLY1";

impl Relay {
    /// Build a relay.
    #[must_use]
    pub fn new(config: Config, push: Box<dyn PushSender>) -> Relay {
        Relay {
            store: Mutex::new(QueueStore::new(config)),
            blobs: Mutex::new(BlobStore::new(config.blobs)),
            push,
            registrations: Mutex::new(PushRegistry::default()),
            shutdown: AtomicBool::new(false),
            changes: AtomicU64::new(0),
        }
    }

    /// A count that moves whenever something held may have changed: a
    /// deposit, a collection, a blob stored or deleted, a sweep.
    pub fn changes(&self) -> u64 {
        self.changes.load(Ordering::Relaxed)
    }

    /// Everything waiting to be collected, as bytes (D-049): sealed records
    /// and finished attachments with their expiry times, nothing else. See
    /// [`QueueStore::snapshot`].
    pub fn snapshot(&self) -> RelayResult<Vec<u8>> {
        let mut w = void_proto::wire::Writer::new();
        w.raw(SNAPSHOT_MAGIC);
        self.store
            .lock()
            .map_err(|_| RelayError::Io)?
            .snapshot(&mut w);
        self.blobs
            .lock()
            .map_err(|_| RelayError::Io)?
            .snapshot(&mut w);
        // D-052, after everything older relays wrote, so their snapshots
        // still load.
        self.registrations
            .lock()
            .map_err(|_| RelayError::Io)?
            .snapshot(&mut w);
        Ok(w.finish())
    }

    /// Load what [`Relay::snapshot`] wrote, into a relay that holds nothing
    /// yet. Returns how many records and attachments were kept.
    pub fn restore_snapshot(&self, bytes: &[u8], now: u64) -> RelayResult<(usize, usize)> {
        let mut r = void_proto::wire::Reader::new(bytes);
        let magic = r
            .raw(SNAPSHOT_MAGIC.len())
            .map_err(|_| RelayError::Malformed)?;
        if magic != SNAPSHOT_MAGIC {
            return Err(RelayError::Malformed);
        }
        let records = self
            .store
            .lock()
            .map_err(|_| RelayError::Io)?
            .restore(&mut r, now)?;
        let blobs = self
            .blobs
            .lock()
            .map_err(|_| RelayError::Io)?
            .restore(&mut r, now)?;
        if r.remaining() > 0 {
            self.registrations
                .lock()
                .map_err(|_| RelayError::Io)?
                .restore(&mut r, now)?;
        }
        r.finish().map_err(|_| RelayError::Malformed)?;
        Ok((records, blobs))
    }

    /// Handle one request frame and produce the response.
    ///
    /// Every path returns a frame of the same size. There is no path that
    /// returns nothing, because silence is itself a signal.
    pub fn handle(&self, request: &Frame, now: u64) -> RelayResult<Frame> {
        if matches!(
            request.kind,
            FrameType::Deposit
                | FrameType::DepositWake
                | FrameType::WakeRegister
                | FrameType::Retrieve
                | FrameType::Collect
                | FrameType::BlobPut
                | FrameType::BlobDelete
        ) {
            self.changes.fetch_add(1, Ordering::Relaxed);
        }
        match request.kind {
            FrameType::Deposit => self.handle_deposit(request, now),
            FrameType::DepositWake => self.handle_deposit_wake(request, now),
            FrameType::Challenge => self.handle_challenge(request, now),
            FrameType::Retrieve => self.handle_retrieve(request, now),
            FrameType::Collect => self.handle_collect(request, now),
            FrameType::WakeRegister => self.handle_wake_register(request, now),
            FrameType::BlobPut => self.handle_blob_put(request, now),
            FrameType::BlobGet => self.handle_blob_get(request, now),
            FrameType::BlobDelete => self.handle_blob_delete(request),
            // A client sending cover traffic gets cover traffic back, so the
            // exchange looks like any other.
            FrameType::Padding => Frame::padding(),
            // Server-only frame types arriving from a client are malformed.
            FrameType::ChallengeReply
            | FrameType::Delivery
            | FrameType::Ack
            | FrameType::Refuse
            | FrameType::BlobChunk => Err(RelayError::Malformed),
        }
    }

    fn handle_blob_put(&self, request: &Frame, now: u64) -> RelayResult<Frame> {
        let put = BlobPut::decode(&request.body)?;
        let mut blobs = self.blobs.lock().map_err(|_| RelayError::Io)?;
        match blobs.put(&put.token, put.index, put.count, &put.sealed, now) {
            Ok(()) => Ok(Frame::new(FrameType::Ack, Vec::new())),
            Err(_) => Ok(Frame::new(FrameType::Refuse, Vec::new())),
        }
    }

    fn handle_blob_get(&self, request: &Frame, now: u64) -> RelayResult<Frame> {
        let get = BlobGet::decode(&request.body)?;
        let blobs = self.blobs.lock().map_err(|_| RelayError::Io)?;
        match blobs.get(&get.token, get.index, now) {
            Ok(sealed) => Ok(Frame::new(FrameType::BlobChunk, sealed)),
            Err(_) => Ok(Frame::new(FrameType::Refuse, Vec::new())),
        }
    }

    fn handle_blob_delete(&self, request: &Frame) -> RelayResult<Frame> {
        if request.body.len() != 32 {
            return Err(RelayError::Malformed);
        }
        let mut token = [0u8; 32];
        token.copy_from_slice(&request.body);
        let mut blobs = self.blobs.lock().map_err(|_| RelayError::Io)?;
        blobs.delete(&token);
        Ok(Frame::new(FrameType::Ack, Vec::new()))
    }

    fn handle_deposit(&self, request: &Frame, now: u64) -> RelayResult<Frame> {
        self.deposit(&request.body, None, now)
    }

    /// A deposit that should wake its reader's phone (D-052).
    fn handle_deposit_wake(&self, request: &Frame, now: u64) -> RelayResult<Frame> {
        let (&kind, body) = request.body.split_first().ok_or(RelayError::Malformed)?;
        let kind = WakeKind::from_byte(kind).map_err(|_| RelayError::Malformed)?;
        self.deposit(body, Some(kind), now)
    }

    fn deposit(&self, body: &[u8], wake: Option<WakeKind>, now: u64) -> RelayResult<Frame> {
        let deposit =
            void_proto::envelope::Deposit::decode(body).map_err(|_| RelayError::Malformed)?;
        let stored = {
            let mut store = self.store.lock().map_err(|_| RelayError::Io)?;
            store.deposit(deposit.queue_id, &deposit.sealed, now)
        };
        if stored.is_err() {
            return Ok(Frame::new(FrameType::Refuse, Vec::new()));
        }
        if let Some(kind) = wake {
            let target = self
                .registrations
                .lock()
                .map_err(|_| RelayError::Io)?
                .target_for(&deposit.queue_id, now);
            if let Some(target) = target {
                // A message waits a random few seconds, so its push and its
                // deposit do not line up exactly for anyone watching Apple's
                // side; a call has to ring.
                let delay = match kind {
                    WakeKind::Message => {
                        void_crypto::rand::below(MAX_MESSAGE_PUSH_DELAY_SECONDS + 1)
                            .map_err(|_| RelayError::Entropy)?
                    }
                    WakeKind::Call => 0,
                };
                self.push.wake(&target, kind, delay);
            }
        }
        Ok(Frame::new(FrameType::Ack, Vec::new()))
    }

    fn handle_challenge(&self, request: &Frame, now: u64) -> RelayResult<Frame> {
        if request.body.len() != 16 {
            return Err(RelayError::Malformed);
        }
        let mut queue_id = [0u8; 16];
        queue_id.copy_from_slice(&request.body);
        let mut store = self.store.lock().map_err(|_| RelayError::Io)?;
        let challenge = store.issue_challenge(queue_id, now)?;
        Ok(Frame::new(FrameType::ChallengeReply, challenge.to_vec()))
    }

    fn handle_retrieve(&self, request: &Frame, now: u64) -> RelayResult<Frame> {
        let req = Retrieve::decode(&request.body)?;
        let result = {
            let mut store = self.store.lock().map_err(|_| RelayError::Io)?;
            let remaining_after = |s: &QueueStore| s.pending(&req.queue_id);
            let got = store.retrieve(req.queue_id, &req.challenge, now, || {
                void_proto::queue::verify_retrieval_proof(
                    &req.queue_id,
                    &req.retrieval_public,
                    &req.challenge,
                    &req.proof,
                )
            });
            got.map(|rec| (rec, remaining_after(&store)))
        };

        match result {
            Ok((Some(rec), remaining)) => {
                let d = Delivery {
                    sealed: rec.sealed,
                    remaining: remaining as u32,
                    next_challenge: None,
                };
                Ok(Frame::new(FrameType::Delivery, d.encode()))
            }
            Ok((None, _)) => {
                // An empty queue produces a Delivery frame with an empty body,
                // not a Refuse. Same type, same size: "nothing waiting" is not
                // distinguishable from "here is a message" to an observer, and
                // not distinguishable from "wrong proof" to a prober either,
                // because a wrong proof yields Refuse which is also the same
                // size.
                let d = Delivery {
                    sealed: Vec::new(),
                    remaining: 0,
                    next_challenge: None,
                };
                Ok(Frame::new(FrameType::Delivery, d.encode()))
            }
            Err(_) => Ok(Frame::new(FrameType::Refuse, Vec::new())),
        }
    }

    /// D-037: deliver the head of a queue without deleting it, deleting
    /// instead the record the client acknowledges. Answered exactly as
    /// `Retrieve` is — a `Delivery`, empty or not, or a reasonless `Refuse` —
    /// so the two are indistinguishable on the wire.
    fn handle_collect(&self, request: &Frame, now: u64) -> RelayResult<Frame> {
        let req = Collect::decode(&request.body)?;
        let result = {
            let mut store = self.store.lock().map_err(|_| RelayError::Io)?;
            let collected = store.collect(req.queue_id, &req.challenge, &req.ack, now, || {
                void_proto::queue::verify_retrieval_proof(
                    &req.queue_id,
                    &req.retrieval_public,
                    &req.challenge,
                    &req.proof,
                )
            });
            // D-048: issued only after a valid proof, so only whoever may
            // collect from the queue ever holds one handed out this way.
            collected.map(|(record, behind)| {
                let next = if req.want_next_challenge {
                    store.issue_challenge(req.queue_id, now).ok()
                } else {
                    None
                };
                (record, behind, next)
            })
        };
        match result {
            Ok((record, behind, next_challenge)) => {
                let d = Delivery {
                    sealed: record.map(|r| r.sealed).unwrap_or_default(),
                    remaining: u32::try_from(behind).unwrap_or(u32::MAX),
                    next_challenge,
                };
                Ok(Frame::new(FrameType::Delivery, d.encode()))
            }
            Err(_) => Ok(Frame::new(FrameType::Refuse, Vec::new())),
        }
    }

    /// A phone's push registration (D-052): its tokens and the mailboxes to
    /// wake it for. The one piece of linkage the relay holds; see
    /// [`crate::push`].
    fn handle_wake_register(&self, request: &Frame, now: u64) -> RelayResult<Frame> {
        // A claim that does not verify (D-052) is refused like anything
        // else the relay will not do: no reason given.
        let Ok(reg) = PushRegistration::decode(&request.body) else {
            return Ok(Frame::new(FrameType::Refuse, Vec::new()));
        };
        let mut registry = self.registrations.lock().map_err(|_| RelayError::Io)?;
        for gone in self.push.gone() {
            registry.forget(&gone);
        }
        match registry.register(&reg, now) {
            Ok(()) => Ok(Frame::new(FrameType::Ack, Vec::new())),
            Err(_) => Ok(Frame::new(FrameType::Refuse, Vec::new())),
        }
    }

    /// How many phones are registered for pushes.
    pub fn push_registrations(&self) -> usize {
        self.registrations.lock().map(|r| r.len()).unwrap_or(0)
    }

    /// Run the retention sweep, over queues and blobs.
    pub fn sweep(&self, now: u64, epoch: u64) -> RelayResult<usize> {
        let records = {
            let mut store = self.store.lock().map_err(|_| RelayError::Io)?;
            store.sweep(now, epoch)
        };
        let mut blobs = self.blobs.lock().map_err(|_| RelayError::Io)?;
        let swept = records + blobs.sweep(now);
        {
            let mut registry = self.registrations.lock().map_err(|_| RelayError::Io)?;
            for gone in self.push.gone() {
                registry.forget(&gone);
            }
            if registry.sweep(now) > 0 {
                self.changes.fetch_add(1, Ordering::Relaxed);
            }
        }
        if swept > 0 {
            self.changes.fetch_add(1, Ordering::Relaxed);
        }
        Ok(swept)
    }

    /// Operational metrics. Deliberately aggregate only: there is no per-queue
    /// reporting, because a relay operator who can watch one queue's activity
    /// has a surveillance capability the design promises not to build.
    pub fn metrics(&self) -> RelayResult<Metrics> {
        let (queues, records) = {
            let store = self.store.lock().map_err(|_| RelayError::Io)?;
            (store.queue_count(), store.record_count())
        };
        let blobs = self.blobs.lock().map_err(|_| RelayError::Io)?;
        Ok(Metrics {
            queues,
            records,
            blobs: blobs.blob_count(),
            blob_bytes: blobs.held_bytes(),
        })
    }

    /// Ask the listener loop to stop.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    /// Is a shutdown pending?
    #[must_use]
    pub fn is_shutting_down(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }
}

/// Aggregate operational metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Metrics {
    /// Queues currently tracked.
    pub queues: usize,
    /// Records currently held.
    pub records: usize,
    /// Attachment blobs currently held.
    pub blobs: usize,
    /// Sealed bytes held across every blob.
    pub blob_bytes: usize,
}

/// Current Unix time in seconds.
#[must_use]
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Serve one connection: read frames, handle them, write responses.
pub fn serve_connection(relay: &Relay, stream: &mut TcpStream) -> RelayResult<()> {
    serve_stream(relay, stream)
}

/// Serve any duplex byte stream: read frames, handle them, write responses, in
/// order. A client may write several frames before reading their responses —
/// attachment transfers do, to keep a slow circuit full — and gets the
/// responses in the order it wrote the requests.
pub fn serve_stream<S: Read + Write>(relay: &Relay, stream: &mut S) -> RelayResult<()> {
    let mut buf = vec![0u8; FRAME_SIZE];
    loop {
        // A shutdown must actually stop serving, not merely stop accepting.
        // Otherwise an operator who has been ordered to take a relay down
        // leaves established circuits running, which is both an availability
        // surprise and — for an operator acting under legal compulsion — a
        // window in which the relay is still handling traffic it was told to
        // stop handling.
        if relay.is_shutting_down() {
            return Ok(());
        }
        match stream.read_exact(&mut buf) {
            Ok(()) => {}
            Err(_) => return Ok(()), // peer closed
        }
        if relay.is_shutting_down() {
            return Ok(());
        }
        let response = match Frame::decode(&buf) {
            Ok(request) => relay
                .handle(&request, now())
                .unwrap_or_else(|_| Frame::new(FrameType::Refuse, Vec::new())),
            // An unparseable frame gets the same refusal as anything else.
            Err(_) => Frame::new(FrameType::Refuse, Vec::new()),
        };
        let bytes = response.encode()?;
        stream.write_all(&bytes).map_err(|_| RelayError::Io)?;
        stream.flush().map_err(|_| RelayError::Io)?;
    }
}

/// Listen on `addr` and serve until shutdown.
///
/// In deployment `addr` is a loopback address that a Tor onion service forwards
/// to; the relay never binds a public interface.
pub fn listen(relay: Arc<Relay>, addr: &str) -> RelayResult<()> {
    let listener = TcpListener::bind(addr).map_err(|_| RelayError::Io)?;
    listener.set_nonblocking(true).map_err(|_| RelayError::Io)?;

    while !relay.is_shutting_down() {
        match listener.accept() {
            Ok((mut stream, _peer)) => {
                // The peer address is deliberately discarded, not logged. Over
                // Tor it is always the local onion forwarder, but a relay that
                // logged it would still be building the connection record §9.1
                // promises does not exist.
                let r = Arc::clone(&relay);
                std::thread::spawn(move || {
                    // The listener is non-blocking so the shutdown check above
                    // can run between `accept` calls, but on at least macOS an
                    // accepted socket inherits that flag from the listener
                    // rather than defaulting to blocking. Left non-blocking,
                    // `serve_connection`'s `read_exact` hits `WouldBlock`
                    // (rather than actually blocking) the moment a second
                    // frame is not yet fully in the kernel buffer, which
                    // `read_exact` treats as any other I/O error and the
                    // connection is torn down after its first frame.
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_nodelay(true);
                    let _ = serve_connection(&r, &mut stream);
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(_) => return Err(RelayError::Io),
        }
    }
    Ok(())
}

/// The local address a bound listener ended up on. Used by tests that bind to
/// port 0.
pub fn bind_ephemeral() -> RelayResult<(TcpListener, String)> {
    let l = TcpListener::bind("127.0.0.1:0").map_err(|_| RelayError::Io)?;
    let addr = l.local_addr().map_err(|_| RelayError::Io)?.to_string();
    Ok((l, addr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use void_proto::envelope::{self, SEALED_RECORD_SIZE};
    use void_proto::queue::QueueId;
    use void_proto::queue::QueueSecret;
    use void_proto::record::{Record, RecordKind};

    struct CountingPush {
        count: AtomicUsize,
        last_delay: Mutex<u64>,
        last_kind: Mutex<Option<WakeKind>>,
    }

    impl PushSender for Arc<CountingPush> {
        fn wake(&self, _target: &PushTarget, kind: WakeKind, delay_seconds: u64) {
            self.count.fetch_add(1, Ordering::SeqCst);
            *self.last_delay.lock().unwrap() = delay_seconds;
            *self.last_kind.lock().unwrap() = Some(kind);
        }
    }

    fn relay() -> Relay {
        Relay::new(Config::default(), Box::new(NoPush))
    }

    fn deposit_frame(q: QueueId) -> Frame {
        let d = void_proto::envelope::Deposit {
            queue_id: q,
            sealed: vec![0xAB; SEALED_RECORD_SIZE],
        };
        Frame::new(FrameType::Deposit, d.encode())
    }

    fn qsecret(seed: u8) -> QueueSecret {
        QueueSecret::from_parts([seed; 32], 0)
    }

    fn collect(r: &Relay, secret: &QueueSecret, now: u64) -> Frame {
        let q = secret.queue_id();
        let ch = r
            .handle(&Frame::new(FrameType::Challenge, q.to_vec()), now)
            .unwrap();
        let mut challenge = [0u8; 32];
        challenge.copy_from_slice(&ch.body);
        r.handle(
            &Frame::new(
                FrameType::Retrieve,
                Retrieve {
                    queue_id: q,
                    challenge,
                    retrieval_public: secret.retrieval_public(),
                    proof: secret.prove_retrieval(&challenge),
                }
                .encode(),
            ),
            now,
        )
        .unwrap()
    }

    #[test]
    fn deposit_then_retrieve_over_the_frame_protocol() {
        let r = relay();
        let secret = qsecret(1);
        let q = secret.queue_id();
        assert_eq!(r.handle(&deposit_frame(q), 0).unwrap().kind, FrameType::Ack);

        let resp = collect(&r, &secret, 0);
        assert_eq!(resp.kind, FrameType::Delivery);
        let d = Delivery::decode(&resp.body).unwrap();
        assert_eq!(d.sealed.len(), SEALED_RECORD_SIZE);
        assert_eq!(d.remaining, 0);
    }

    #[test]
    fn a_real_sealed_record_survives_the_round_trip() {
        let r = relay();
        let secret = qsecret(5);
        let rec = Record {
            kind: RecordKind::Payload,
            message_id: 1,
            index: 0,
            count: 1,
            body: b"end to end".to_vec(),
        };
        let dep = envelope::seal(&secret.deposit_key(), &rec).unwrap();
        let q = dep.queue_id;

        r.handle(&Frame::new(FrameType::Deposit, dep.encode()), 0)
            .unwrap();
        let resp = collect(&r, &secret, 0);
        let d = Delivery::decode(&resp.body).unwrap();
        let opened = envelope::open(
            &secret.deposit_key(),
            &void_proto::envelope::Deposit {
                queue_id: q,
                sealed: d.sealed,
            },
        )
        .unwrap();
        assert_eq!(opened.body, b"end to end");
    }

    fn collect_acked(r: &Relay, secret: &QueueSecret, ack: [u8; 32], now: u64) -> Frame {
        let q = secret.queue_id();
        let ch = r
            .handle(&Frame::new(FrameType::Challenge, q.to_vec()), now)
            .unwrap();
        let mut challenge = [0u8; 32];
        challenge.copy_from_slice(&ch.body);
        r.handle(
            &Frame::new(
                FrameType::Collect,
                Collect {
                    queue_id: q,
                    challenge,
                    retrieval_public: secret.retrieval_public(),
                    proof: secret.prove_retrieval(&challenge),
                    ack,
                    want_next_challenge: false,
                }
                .encode(),
            ),
            now,
        )
        .unwrap()
    }

    #[test]
    fn a_lost_delivery_is_delivered_again_over_the_frame_protocol() {
        use crate::protocol::{record_digest, NO_ACK};
        let r = relay();
        let secret = qsecret(3);
        let q = secret.queue_id();
        r.handle(&deposit_frame(q), 0).unwrap();
        r.handle(&deposit_frame(q), 0).unwrap();

        let first = collect_acked(&r, &secret, NO_ACK, 0);
        assert_eq!(first.kind, FrameType::Delivery);
        let first = Delivery::decode(&first.body).unwrap();
        assert_eq!(first.remaining, 1);
        // Pretend that answer never arrived: the same record comes back.
        let again = Delivery::decode(&collect_acked(&r, &secret, NO_ACK, 0).body).unwrap();
        assert_eq!(again, first);

        let ack = record_digest(&first.sealed);
        let second = Delivery::decode(&collect_acked(&r, &secret, ack, 0).body).unwrap();
        assert_eq!(
            (second.sealed.len(), second.remaining),
            (SEALED_RECORD_SIZE, 0)
        );
        let done =
            Delivery::decode(&collect_acked(&r, &secret, record_digest(&second.sealed), 0).body)
                .unwrap();
        assert!(done.sealed.is_empty());
        // And a plain `Retrieve` still works for clients that predate D-037.
        r.handle(&deposit_frame(q), 0).unwrap();
        let old = Delivery::decode(&collect(&r, &secret, 0).body).unwrap();
        assert_eq!(old.sealed.len(), SEALED_RECORD_SIZE);
        let empty = Delivery::decode(&collect(&r, &secret, 0).body).unwrap();
        assert!(empty.sealed.is_empty());
    }

    #[test]
    fn a_collect_can_carry_the_next_challenge_so_the_next_needs_no_round_trip() {
        use crate::protocol::{record_digest, NO_ACK};
        let r = relay();
        let secret = qsecret(5);
        let q = secret.queue_id();
        r.handle(&deposit_frame(q), 0).unwrap();
        r.handle(&deposit_frame(q), 0).unwrap();
        let ch = r
            .handle(&Frame::new(FrameType::Challenge, q.to_vec()), 0)
            .unwrap();
        let mut challenge = [0u8; 32];
        challenge.copy_from_slice(&ch.body);
        let mut ack = NO_ACK;
        let mut got = 0;
        for _ in 0..4 {
            let resp = r
                .handle(
                    &Frame::new(
                        FrameType::Collect,
                        Collect {
                            queue_id: q,
                            challenge,
                            retrieval_public: secret.retrieval_public(),
                            proof: secret.prove_retrieval(&challenge),
                            ack,
                            want_next_challenge: true,
                        }
                        .encode(),
                    ),
                    0,
                )
                .unwrap();
            assert_eq!(resp.kind, FrameType::Delivery);
            let d = Delivery::decode(&resp.body).unwrap();
            challenge = d.next_challenge.expect("asked for, so given");
            if d.sealed.is_empty() {
                break;
            }
            got += 1;
            ack = record_digest(&d.sealed);
        }
        assert_eq!(got, 2, "both records, one round trip each after the first");
        // A challenge handed out this way is single-use like any other.
        let reuse = Collect {
            queue_id: q,
            challenge: [9u8; 32],
            retrieval_public: secret.retrieval_public(),
            proof: secret.prove_retrieval(&[9u8; 32]),
            ack: NO_ACK,
            want_next_challenge: true,
        };
        let resp = r
            .handle(&Frame::new(FrameType::Collect, reuse.encode()), 0)
            .unwrap();
        assert_eq!(resp.kind, FrameType::Refuse);
        assert!(resp.body.is_empty(), "a refusal gives no challenge away");
    }

    #[test]
    fn a_snapshot_brings_back_what_was_waiting_and_nothing_else() {
        use crate::protocol::{BlobPut, Delivery, NO_ACK};
        let r = relay();
        let secret = qsecret(7);
        let q = secret.queue_id();
        r.handle(&deposit_frame(q), 100).unwrap();
        r.handle(&deposit_frame(q), 100).unwrap();
        // A finished attachment, and one still uploading.
        let token = [8u8; 32];
        for index in 0..8 {
            let put = BlobPut {
                token,
                index,
                count: 8,
                sealed: vec![index as u8; void_proto::attachment::SEALED_CHUNK_LEN],
            };
            r.handle(&Frame::new(FrameType::BlobPut, put.encode()), 100)
                .unwrap();
        }
        let half = BlobPut {
            token: [9u8; 32],
            index: 0,
            count: 8,
            sealed: vec![1u8; void_proto::attachment::SEALED_CHUNK_LEN],
        };
        r.handle(&Frame::new(FrameType::BlobPut, half.encode()), 100)
            .unwrap();
        assert!(r.changes() > 0);

        let bytes = r.snapshot().unwrap();
        let back = relay();
        assert_eq!(back.restore_snapshot(&bytes, 200).unwrap(), (2, 1));
        // The records are collectable again, exactly as deposited.
        let first = Delivery::decode(&collect_acked(&back, &secret, NO_ACK, 200).body).unwrap();
        assert_eq!(first.remaining, 1);
        let get = crate::protocol::BlobGet { token, index: 3 };
        let chunk = back
            .handle(&Frame::new(FrameType::BlobGet, get.encode()), 200)
            .unwrap();
        assert_eq!(chunk.kind, FrameType::BlobChunk);
        assert_eq!(
            chunk.body,
            vec![3u8; void_proto::attachment::SEALED_CHUNK_LEN]
        );
        // Past their expiry, nothing comes back.
        let later = relay();
        let far = 100 + crate::store::Config::default().ttl_seconds + 1;
        assert_eq!(later.restore_snapshot(&bytes, far).unwrap(), (0, 0));
        // Anything else is refused, not half read.
        assert!(relay().restore_snapshot(b"not a snapshot", 0).is_err());
        assert!(relay()
            .restore_snapshot(&bytes[..bytes.len() - 3], 0)
            .is_err());
    }

    #[test]
    fn a_collect_with_a_bad_proof_is_refused_like_a_retrieve() {
        use crate::protocol::NO_ACK;
        let r = relay();
        let secret = qsecret(4);
        let q = secret.queue_id();
        r.handle(&deposit_frame(q), 0).unwrap();
        let ch = r
            .handle(&Frame::new(FrameType::Challenge, q.to_vec()), 0)
            .unwrap();
        let mut challenge = [0u8; 32];
        challenge.copy_from_slice(&ch.body);
        let resp = r
            .handle(
                &Frame::new(
                    FrameType::Collect,
                    Collect {
                        queue_id: q,
                        challenge,
                        retrieval_public: secret.retrieval_public(),
                        proof: [0u8; 64],
                        ack: NO_ACK,
                        want_next_challenge: false,
                    }
                    .encode(),
                ),
                0,
            )
            .unwrap();
        assert_eq!(resp.kind, FrameType::Refuse);
        assert!(resp.body.is_empty());
    }

    #[test]
    fn an_empty_queue_returns_a_delivery_not_a_refusal() {
        let r = relay();
        let secret = qsecret(1);
        r.handle(&deposit_frame(secret.queue_id()), 0).unwrap();
        collect(&r, &secret, 0);
        let resp = collect(&r, &secret, 0);
        assert_eq!(resp.kind, FrameType::Delivery);
        assert!(Delivery::decode(&resp.body).unwrap().sealed.is_empty());
    }

    #[test]
    fn every_response_is_the_same_size_on_the_wire() {
        // The whole point of the fixed frame: an observer cannot tell a deposit
        // ack from a delivery from a refusal.
        let r = relay();
        let q = [1u8; 16];
        let ack = r.handle(&deposit_frame(q), 0).unwrap();
        let ch = r
            .handle(&Frame::new(FrameType::Challenge, q.to_vec()), 0)
            .unwrap();
        let refuse = r
            .handle(
                &Frame::new(
                    FrameType::Retrieve,
                    Retrieve {
                        queue_id: [9u8; 16],
                        challenge: [0u8; 32],
                        retrieval_public: [0u8; 32],
                        proof: [0u8; 64],
                    }
                    .encode(),
                ),
                0,
            )
            .unwrap();
        let pad = r.handle(&Frame::padding().unwrap(), 0).unwrap();

        let sizes: Vec<usize> = [ack, ch, refuse, pad]
            .iter()
            .map(|f| f.encode().unwrap().len())
            .collect();
        assert!(sizes.iter().all(|&s| s == FRAME_SIZE), "{sizes:?}");
    }

    #[test]
    fn a_bad_proof_yields_refuse_with_no_detail() {
        let r = relay();
        let secret = qsecret(1);
        let q = secret.queue_id();
        r.handle(&deposit_frame(q), 0).unwrap();
        let ch = r
            .handle(&Frame::new(FrameType::Challenge, q.to_vec()), 0)
            .unwrap();
        let mut challenge = [0u8; 32];
        challenge.copy_from_slice(&ch.body);
        let resp = r
            .handle(
                &Frame::new(
                    FrameType::Retrieve,
                    Retrieve {
                        queue_id: q,
                        challenge,
                        retrieval_public: secret.retrieval_public(),
                        proof: [0u8; 64],
                    }
                    .encode(),
                ),
                0,
            )
            .unwrap();
        assert_eq!(resp.kind, FrameType::Refuse);
        assert!(resp.body.is_empty(), "a refusal must carry no reason");
        assert_eq!(r.metrics().unwrap().records, 1, "the record must survive");
    }

    #[test]
    fn a_key_that_does_not_address_the_queue_is_refused() {
        // The check that makes registration unnecessary: an attacker who owns a
        // valid key pair cannot use it to collect from someone else's queue.
        let r = relay();
        let victim = qsecret(1);
        let attacker = qsecret(2);
        let q = victim.queue_id();
        r.handle(&deposit_frame(q), 0).unwrap();

        let ch = r
            .handle(&Frame::new(FrameType::Challenge, q.to_vec()), 0)
            .unwrap();
        let mut challenge = [0u8; 32];
        challenge.copy_from_slice(&ch.body);
        let resp = r
            .handle(
                &Frame::new(
                    FrameType::Retrieve,
                    Retrieve {
                        queue_id: q,
                        challenge,
                        // A perfectly valid key and a perfectly valid signature
                        // — for the wrong queue.
                        retrieval_public: attacker.retrieval_public(),
                        proof: attacker.prove_retrieval(&challenge),
                    }
                    .encode(),
                ),
                0,
            )
            .unwrap();
        assert_eq!(resp.kind, FrameType::Refuse);
        assert_eq!(r.metrics().unwrap().records, 1);
    }

    #[test]
    fn only_a_hinted_deposit_into_a_registered_mailbox_wakes_its_phone() {
        let push = Arc::new(CountingPush {
            count: AtomicUsize::new(0),
            last_delay: Mutex::new(999),
            last_kind: Mutex::new(None),
        });
        let r = Relay::new(Config::default(), Box::new(Arc::clone(&push)));
        let mailbox = void_proto::queue::QueueSecret::from_parts([7u8; 32], 0);
        let q = mailbox.queue_id();
        let reg = PushRegistration::frames(false, &[5u8; 32], &[6u8; 32], &[mailbox]).remove(0);
        // A claim that does not verify is refused, and registers nothing.
        let mut forged = reg.clone();
        forged.claims[0].proof[5] ^= 1;
        let refused = r
            .handle(&Frame::new(FrameType::WakeRegister, forged.encode()), 0)
            .unwrap();
        assert_eq!(refused.kind, FrameType::Refuse);
        assert_eq!(r.push_registrations(), 0);
        let ack = r
            .handle(&Frame::new(FrameType::WakeRegister, reg.encode()), 0)
            .unwrap();
        assert_eq!(ack.kind, FrameType::Ack);
        assert_eq!(r.push_registrations(), 1);

        let wake = |kind: WakeKind, queue: QueueId| {
            let mut body = vec![kind.to_byte()];
            body.extend_from_slice(&deposit_frame(queue).body);
            Frame::new(FrameType::DepositWake, body)
        };
        // A plain deposit — a receipt, cover — wakes nobody.
        r.handle(&deposit_frame(q), 0).unwrap();
        assert_eq!(push.count.load(Ordering::SeqCst), 0);
        // A message does, after a short random wait.
        assert_eq!(
            r.handle(&wake(WakeKind::Message, q), 0).unwrap().kind,
            FrameType::Ack
        );
        assert_eq!(push.count.load(Ordering::SeqCst), 1);
        assert!(*push.last_delay.lock().unwrap() <= MAX_MESSAGE_PUSH_DELAY_SECONDS);
        // A call rings at once.
        r.handle(&wake(WakeKind::Call, q), 0).unwrap();
        assert_eq!(*push.last_kind.lock().unwrap(), Some(WakeKind::Call));
        assert_eq!(*push.last_delay.lock().unwrap(), 0);
        // A mailbox nobody registered: stored, no push.
        r.handle(&wake(WakeKind::Message, [2u8; 16]), 0).unwrap();
        assert_eq!(push.count.load(Ordering::SeqCst), 2);
        assert_eq!(r.metrics().unwrap().records, 4);
        // A bad kind is malformed.
        let mut bad = wake(WakeKind::Message, q);
        bad.body[0] = 9;
        assert!(r.handle(&bad, 0).is_err());

        // Registrations come back after a restart.
        let snap = r.snapshot().unwrap();
        let again = Relay::new(Config::default(), Box::new(NoPush));
        again.restore_snapshot(&snap, 1).unwrap();
        assert_eq!(again.push_registrations(), 1);
    }

    #[test]
    fn server_only_frame_types_from_a_client_are_malformed() {
        let r = relay();
        for kind in [
            FrameType::ChallengeReply,
            FrameType::Delivery,
            FrameType::Ack,
            FrameType::Refuse,
        ] {
            assert!(r.handle(&Frame::new(kind, vec![]), 0).is_err(), "{kind:?}");
        }
    }

    #[test]
    fn padding_is_answered_with_padding() {
        let r = relay();
        let resp = r.handle(&Frame::padding().unwrap(), 0).unwrap();
        assert_eq!(resp.kind, FrameType::Padding);
    }

    #[test]
    fn metrics_are_aggregate_only() {
        let r = relay();
        r.handle(&deposit_frame([1u8; 16]), 0).unwrap();
        r.handle(&deposit_frame([2u8; 16]), 0).unwrap();
        let m = r.metrics().unwrap();
        assert_eq!(m.queues, 2);
        assert_eq!(m.records, 2);
        // There is intentionally no per-queue metric accessor on Relay.
    }

    #[test]
    fn sweep_expires_records() {
        let r = relay();
        r.handle(&deposit_frame([1u8; 16]), 1000).unwrap();
        assert_eq!(r.metrics().unwrap().records, 1);
        let ttl = void_proto::queue::DEFAULT_TTL_SECONDS;
        assert_eq!(r.sweep(1000 + ttl + 1, 0).unwrap(), 1);
        assert_eq!(r.metrics().unwrap().records, 0);
        assert_eq!(r.metrics().unwrap().queues, 0);
    }

    #[test]
    fn a_blob_goes_in_and_comes_out_through_frames() {
        use crate::protocol::{BlobGet, BlobPut};
        use void_proto::attachment::SEALED_CHUNK_LEN;
        let r = relay();
        let token = [8u8; 32];
        for index in 0..3u32 {
            let put = BlobPut {
                token,
                index,
                count: 3,
                sealed: vec![index as u8; SEALED_CHUNK_LEN],
            };
            let resp = r
                .handle(&Frame::new(FrameType::BlobPut, put.encode()), 0)
                .unwrap();
            assert_eq!(resp.kind, FrameType::Ack);
        }
        assert_eq!(r.metrics().unwrap().blobs, 1);
        assert_eq!(
            r.metrics().unwrap().records,
            0,
            "blobs are not queue records"
        );

        let get = |index: u32| {
            r.handle(
                &Frame::new(FrameType::BlobGet, BlobGet { token, index }.encode()),
                0,
            )
            .unwrap()
        };
        let chunk = get(2);
        assert_eq!(chunk.kind, FrameType::BlobChunk);
        assert_eq!(chunk.body, vec![2u8; SEALED_CHUNK_LEN]);
        assert_eq!(get(3).kind, FrameType::Refuse);

        // Every answer is one frame size, a chunk or a refusal alike.
        for f in [chunk, get(9)] {
            assert_eq!(f.encode().unwrap().len(), FRAME_SIZE);
        }

        let deleted = r
            .handle(&Frame::new(FrameType::BlobDelete, token.to_vec()), 0)
            .unwrap();
        assert_eq!(deleted.kind, FrameType::Ack);
        assert_eq!(get(0).kind, FrameType::Refuse);
        // Deleting what is not there is acknowledged just the same.
        let again = r
            .handle(&Frame::new(FrameType::BlobDelete, token.to_vec()), 0)
            .unwrap();
        assert_eq!(again.kind, FrameType::Ack);
        assert_eq!(r.metrics().unwrap().blob_bytes, 0);
    }

    #[test]
    fn a_blob_chunk_from_a_client_is_malformed() {
        let r = relay();
        assert!(r
            .handle(&Frame::new(FrameType::BlobChunk, vec![]), 0)
            .is_err());
    }

    #[test]
    fn end_to_end_over_a_real_socket() {
        let relay = Arc::new(relay());
        let (listener, addr) = bind_ephemeral().unwrap();
        drop(listener);
        let r2 = Arc::clone(&relay);
        let a2 = addr.clone();
        let handle = std::thread::spawn(move || {
            let _ = listen(r2, &a2);
        });
        // Give the listener a moment to bind.
        std::thread::sleep(std::time::Duration::from_millis(150));

        let q = [3u8; 16];
        let mut stream = match TcpStream::connect(&addr) {
            Ok(s) => s,
            Err(_) => {
                relay.shutdown();
                let _ = handle.join();
                return; // sandboxed environments may forbid loopback
            }
        };
        stream
            .write_all(&deposit_frame(q).encode().unwrap())
            .unwrap();
        let mut buf = vec![0u8; FRAME_SIZE];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(Frame::decode(&buf).unwrap().kind, FrameType::Ack);
        assert_eq!(relay.metrics().unwrap().records, 1);

        relay.shutdown();
        drop(stream);
        let _ = handle.join();
    }
}
