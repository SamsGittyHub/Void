//! What the relay can see once collection runs over lanes (D-048): each
//! mailbox on a connection of its own, a new mailbox every day, and cover
//! deposits instead of padding frames.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use void_client::engine::{Engine, SecurityMode, TickOutcome};
use void_client::lanes::LaneOpener;
use void_client::transport::{MemoryTransport, Transport, TransportKind};
use void_client::ClientResult;
use void_proto::identity::Identity;
use void_proto::queue::{QueueId, EPOCH_SECONDS};
use void_proto::record::PAD_INTERVAL_MS;
use void_relay::protocol::{Collect, Frame, FrameType};
use void_relay::server::{NoPush, Relay};
use void_relay::store::Config;
use void_store::model::Settings;

/// Everything one connection sent: frame types, and the queues it named.
#[derive(Default)]
struct Seen {
    kinds: Vec<FrameType>,
    queues: BTreeSet<QueueId>,
}

type Log = Arc<Mutex<BTreeMap<usize, Seen>>>;

/// A connection to the relay that writes down what it carries, as a relay
/// keeping logs would — per connection, which is what a circuit is to it.
struct Logged {
    inner: MemoryTransport,
    log: Log,
    id: usize,
}

impl Logged {
    fn note(&self, request: &Frame) {
        let mut log = self.log.lock().unwrap();
        let seen = log.entry(self.id).or_default();
        seen.kinds.push(request.kind);
        let queue = match request.kind {
            FrameType::Challenge => request.body.get(..16).map(|b| {
                let mut q = [0u8; 16];
                q.copy_from_slice(b);
                q
            }),
            FrameType::Collect => Collect::decode(&request.body).ok().map(|c| c.queue_id),
            _ => None,
        };
        if let Some(q) = queue {
            seen.queues.insert(q);
        }
    }
}

impl Transport for Logged {
    fn kind(&self) -> TransportKind {
        TransportKind::InMemory
    }
    fn exchange(&mut self, request: &Frame) -> ClientResult<Frame> {
        self.note(request);
        self.inner.exchange(request)
    }
    fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }
    fn disconnect(&mut self) {
        self.inner.disconnect();
    }
}

/// Opens a fresh logged connection per lane, as Arti's isolated client
/// opens a fresh circuit.
struct Opener {
    relay: Arc<Relay>,
    clock: Arc<Mutex<u64>>,
    log: Log,
    next: Arc<Mutex<usize>>,
}

impl LaneOpener for Opener {
    fn open(&self) -> ClientResult<Box<dyn Transport>> {
        let id = {
            let mut n = self.next.lock().unwrap();
            *n += 1;
            *n
        };
        Ok(Box::new(Logged {
            inner: MemoryTransport::new(Arc::clone(&self.relay), Arc::clone(&self.clock)),
            log: Arc::clone(&self.log),
            id,
        }))
    }
}

struct World {
    relay: Arc<Relay>,
    clock: Arc<Mutex<u64>>,
    log: Log,
    next: Arc<Mutex<usize>>,
}

impl World {
    fn new() -> World {
        World {
            relay: Arc::new(Relay::new(Config::default(), Box::new(NoPush))),
            clock: Arc::new(Mutex::new(0)),
            log: Arc::default(),
            next: Arc::new(Mutex::new(1_000)),
        }
    }

    /// An engine whose deposits go over connection `main_id` and whose
    /// lanes each open a connection of their own.
    fn engine(&self, seed: u8, main_id: usize, threaded: bool) -> Engine {
        let identity = Identity::from_seeds(&[seed; 32], &[seed ^ 0x55; 32], &[seed ^ 0xAA; 32]);
        let main = Logged {
            inner: MemoryTransport::new(Arc::clone(&self.relay), Arc::clone(&self.clock)),
            log: Arc::clone(&self.log),
            id: main_id,
        };
        let mut e = Engine::new(
            identity,
            Settings::default(),
            Box::new(main),
            SecurityMode::InsecureForTesting,
            0,
        )
        .unwrap();
        if threaded {
            e.set_lane_opener(Some(Arc::new(Opener {
                relay: Arc::clone(&self.relay),
                clock: Arc::clone(&self.clock),
                log: Arc::clone(&self.log),
                next: Arc::clone(&self.next),
            })));
        }
        e
    }
}

fn connect(a: &mut Engine, b: &mut Engine, t: &mut u64, threaded: bool) -> ([u8; 32], [u8; 32]) {
    let invite = a
        .create_invite(b"relay.onion", "", "B", *t / 1000, 86_400)
        .unwrap();
    let fetch = b.open_invite(&invite.link, *t / 1000).unwrap();
    let a_fp = a.fingerprint();
    let b_fp = b.fingerprint();
    let mut confirmed = false;
    for _ in 0..3_000 {
        let _ = a.tick(*t);
        let _ = b.tick(*t);
        for event in b.take_contact_events() {
            if matches!(event, void_client::engine::ContactEvent::InviteReady { fetch_id, .. } if fetch_id == fetch)
            {
                b.confirm_invite(&fetch, "A", "hi", *t / 1000).unwrap();
                confirmed = true;
            }
        }
        if confirmed && a.contact(&b_fp).is_some() && b.has_heard_from(&a_fp) {
            return (a_fp, b_fp);
        }
        *t += PAD_INTERVAL_MS;
        if threaded {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }
    panic!("never connected");
}

fn deliver(
    from: &mut Engine,
    to: &mut Engine,
    to_fp: &[u8; 32],
    text: &str,
    t: &mut u64,
    threaded: bool,
) {
    from.send(to_fp, text, *t / 1000).unwrap();
    for _ in 0..3_000 {
        let _ = from.tick(*t);
        if let Ok(TickOutcome::Retrieved(messages)) = to.tick(*t) {
            if messages.iter().any(|m| m.text == text) {
                return;
            }
        }
        *t += PAD_INTERVAL_MS;
        if threaded {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }
    panic!("{text:?} never arrived");
}

#[test]
fn each_mailbox_is_collected_over_a_connection_of_its_own_and_the_send_stream_only_deposits() {
    let world = World::new();
    let mut ada = world.engine(1, 1, true);
    let mut bea = world.engine(2, 2, true);
    let mut t = 1_800_000_000_000u64;
    let (ada_fp, bea_fp) = connect(&mut ada, &mut bea, &mut t, true);
    deliver(&mut ada, &mut bea, &bea_fp, "over lanes", &mut t, true);
    deliver(&mut bea, &mut ada, &ada_fp, "and back", &mut t, true);

    let log = world.log.lock().unwrap();
    for main in [1usize, 2] {
        let seen = &log[&main];
        assert!(!seen.kinds.is_empty());
        assert!(
            // A deposit with a wake hint (D-052) is still a deposit.
            seen.kinds
                .iter()
                .all(|k| matches!(k, FrameType::Deposit | FrameType::DepositWake)),
            "the send stream carries deposits only — no padding frame, no collection: {:?}",
            seen.kinds
                .iter()
                .filter(|k| !matches!(k, FrameType::Deposit | FrameType::DepositWake))
                .collect::<Vec<_>>()
        );
    }
    let lanes: Vec<&Seen> = log
        .iter()
        .filter(|(id, _)| **id >= 1_000)
        .map(|(_, s)| s)
        .collect();
    assert!(
        lanes.len() >= 2 * 4,
        "a lane per mailbox, cover mailboxes included"
    );
    for lane in &lanes {
        assert!(
            lane.queues.len() <= 1,
            "a connection collected from {} queues; a relay could link them",
            lane.queues.len()
        );
        assert!(lane
            .kinds
            .iter()
            .all(|k| matches!(k, FrameType::Challenge | FrameType::Collect)));
    }
}

#[test]
fn cover_deposits_go_to_mailboxes_the_device_empties_itself() {
    let world = World::new();
    let mut ada = world.engine(3, 1, false);
    let mut t = 1_800_000_000_000u64;
    // A minute idle: about sixty cover deposits, collected back as it goes.
    for _ in 0..60 {
        let _ = ada.tick(t);
        t += PAD_INTERVAL_MS;
    }
    let deposits = world.log.lock().unwrap()[&1]
        .kinds
        .iter()
        .filter(|k| **k == FrameType::Deposit)
        .count();
    assert!(deposits >= 55, "an idle slot is a deposit: {deposits}");
    // Another quarter of a minute and the relay holds only what was
    // deposited since each cover mailbox was last emptied.
    for _ in 0..15 {
        let _ = ada.tick(t);
        t += PAD_INTERVAL_MS;
    }
    let held = world.relay.metrics().unwrap().records;
    assert!(held < 30, "cover piles up on the relay: {held} records");
}

#[test]
fn a_contacts_mailbox_changes_every_day_and_days_missed_are_caught_up() {
    let world = World::new();
    let mut ada = world.engine(5, 1, false);
    let mut bea = world.engine(6, 2, false);
    // Late on some day.
    let day = 20_500u64;
    let mut t = (day * EPOCH_SECONDS + 20 * 3600) * 1000;
    let (ada_fp, bea_fp) = connect(&mut ada, &mut bea, &mut t, false);
    let first_day: BTreeSet<QueueId> = bea.collected_queue_ids().into_iter().collect();

    // Bea is away for three days. Ada writes once a day.
    let mut sent = Vec::new();
    for d in 1..=3u64 {
        t = ((day + d) * EPOCH_SECONDS + 10 * 3600) * 1000;
        let text = format!("day {d}");
        ada.send(&bea_fp, &text, t / 1000).unwrap();
        for _ in 0..30 {
            let _ = ada.tick(t);
            t += PAD_INTERVAL_MS;
        }
        assert_eq!(ada.outbox_len(), 0);
        sent.push(text);
    }

    // Back: every day's message arrives, each from that day's mailbox.
    let mut got = Vec::new();
    for _ in 0..200 {
        if let Ok(TickOutcome::Retrieved(messages)) = bea.tick(t) {
            got.extend(messages.into_iter().map(|m| m.text));
        }
        let _ = ada.tick(t);
        t += PAD_INTERVAL_MS;
    }
    for text in &sent {
        assert!(got.contains(text), "{text} missing; got {got:?}");
    }
    let now_ids: BTreeSet<QueueId> = bea.collected_queue_ids().into_iter().collect();
    assert!(
        first_day.is_disjoint(&now_ids),
        "today's mailboxes share nothing with those of four days ago"
    );
    // And the conversation still goes both ways.
    deliver(&mut bea, &mut ada, &ada_fp, "I'm back", &mut t, false);
}

#[test]
fn a_message_queued_before_midnight_and_sent_after_still_arrives() {
    let world = World::new();
    let mut ada = world.engine(7, 1, false);
    let mut bea = world.engine(8, 2, false);
    let day = 20_600u64;
    let mut t = (day * EPOCH_SECONDS + 22 * 3600) * 1000;
    let (_, bea_fp) = connect(&mut ada, &mut bea, &mut t, false);

    // Queued at 23:59, but Ada is offline until 03:00: it goes out sealed
    // for the new day's mailbox, which is the one Bea reads by then.
    t = ((day + 1) * EPOCH_SECONDS - 60) * 1000;
    let _ = ada.tick(t);
    ada.send(&bea_fp, "sealed yesterday", t / 1000).unwrap();
    t = ((day + 1) * EPOCH_SECONDS + 3 * 3600) * 1000;
    let mut got = false;
    for _ in 0..200 {
        let _ = ada.tick(t);
        if let Ok(TickOutcome::Retrieved(messages)) = bea.tick(t) {
            got |= messages.iter().any(|m| m.text == "sealed yesterday");
        }
        t += PAD_INTERVAL_MS;
        if got {
            break;
        }
    }
    assert!(got);
}

#[test]
fn a_contact_whose_clock_runs_ahead_across_midnight_still_gets_through() {
    let world = World::new();
    let mut ada = world.engine(9, 1, false);
    let mut bea = world.engine(10, 2, false);
    let day = 20_700u64;
    let mut t = (day * EPOCH_SECONDS + 21 * 3600) * 1000;
    let (_, bea_fp) = connect(&mut ada, &mut bea, &mut t, false);

    // 23:40 for Bea; Ada's clock says 00:20 — tomorrow.
    let bea_t = ((day + 1) * EPOCH_SECONDS - 20 * 60) * 1000;
    let ada_t = bea_t + 40 * 60 * 1000;
    ada.send(&bea_fp, "from tomorrow", ada_t / 1000).unwrap();
    let mut got = false;
    for i in 0..200u64 {
        let _ = ada.tick(ada_t + i * PAD_INTERVAL_MS);
        if let Ok(TickOutcome::Retrieved(messages)) = bea.tick(bea_t + i * PAD_INTERVAL_MS) {
            got |= messages.iter().any(|m| m.text == "from tomorrow");
        }
        if got {
            break;
        }
    }
    assert!(
        got,
        "Bea reads tomorrow's mailbox in the last hour of today"
    );
}
