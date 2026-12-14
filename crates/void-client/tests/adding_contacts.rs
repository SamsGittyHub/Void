//! Adding a contact with a code, under everything that goes wrong in practice
//! (D-036, D-037, D-038).
//!
//! Two phones and a relay. One shows a code, the other scans it — and along
//! the way the network loses requests and, worse, answers the relay already
//! acted on; people cancel and scan again; phones restart halfway; both people
//! scan each other at once; an attempt goes unanswered and they try again the
//! other way round. Each trial passes only when, at the end, each phone has
//! the other and a message sent each way arrives.
//!
//! The deterministic tests below each pin one of those situations. The last
//! test runs randomised trials mixing all of them: a handful by default, and
//! as many as `VOID_CONTACT_TRIALS` says, e.g.
//!
//! ```text
//! VOID_CONTACT_TRIALS=10000 CARGO_PROFILE_TEST_OPT_LEVEL=3 \
//!     cargo test -p void-client --test adding_contacts -- --nocapture
//! ```

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use void_client::engine::{ContactEvent, Engine, SecurityMode, TickOutcome};
use void_client::transport::{MemoryTransport, Transport, TransportKind};
use void_client::{ClientError, ClientResult};
use void_crypto::argon2;
use void_proto::identity::Identity;
use void_proto::queue::QueueId;
use void_relay::protocol::{Frame, FrameType};
use void_relay::server::{NoPush, Relay};
use void_relay::store::Config;
use void_store::db::{Database, FileBackend};
use void_store::model::Settings;
use void_store::vault::SoftwareVault;

const RELAY: &str = "relay.onion:9443";
const DAY: u64 = 24 * 60 * 60;
/// The app ticks the engine once a second.
const TICK_MS: u64 = 1000;

/// A small deterministic generator, so a failing trial can be replayed from
/// its seed.
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03 | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    /// True with probability `per_mille` / 1000.
    fn chance(&mut self, per_mille: u64) -> bool {
        self.below(1000) < per_mille
    }
}

/// How unreliable a phone's connection is, in exchanges per thousand.
#[derive(Clone, Copy)]
struct Faults {
    /// The request never reaches the relay.
    lost_requests: u64,
    /// The relay acts on the request, and its answer never comes back — the
    /// case that, before D-037, lost a collected record for good.
    lost_answers: u64,
    /// The relay predates D-037: it refuses `Collect` and only knows
    /// `Retrieve`, as a relay does that has not been updated yet.
    old_relay: bool,
}

const RELIABLE: Faults = Faults {
    lost_requests: 0,
    lost_answers: 0,
    old_relay: false,
};

struct Flaky {
    inner: MemoryTransport,
    rng: Rng,
    faults: Faults,
}

impl Transport for Flaky {
    fn kind(&self) -> TransportKind {
        TransportKind::InMemory
    }

    fn exchange(&mut self, request: &Frame) -> ClientResult<Frame> {
        if self.rng.chance(self.faults.lost_requests) {
            return Err(ClientError::TorUnavailable);
        }
        if self.faults.old_relay && request.kind == FrameType::Collect {
            // What an old relay's listener answers a frame type it does not
            // know.
            return Ok(Frame::new(FrameType::Refuse, Vec::new()));
        }
        let response = self.inner.exchange(request)?;
        if self.rng.chance(self.faults.lost_answers) {
            return Err(ClientError::TorUnavailable);
        }
        Ok(response)
    }

    fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    fn disconnect(&mut self) {
        self.inner.disconnect();
    }
}

/// The relay both phones reach, and its clock.
struct World {
    relay: Arc<Relay>,
    clock: Arc<Mutex<u64>>,
    now_ms: u64,
    /// What changed, second by second, for a failing trial's report.
    trace: Vec<String>,
    last: (String, String),
    start_ms: u64,
    seen: (usize, usize, usize, usize),
}

impl World {
    fn new() -> World {
        World {
            relay: Arc::new(Relay::new(Config::default(), Box::new(NoPush))),
            clock: Arc::new(Mutex::new(0)),
            // A plausible present, so expiry arithmetic is realistic.
            now_ms: 1_800_000_000_000,
            trace: Vec::new(),
            last: (String::new(), String::new()),
            start_ms: 1_800_000_000_000,
            seen: (0, 0, 0, 0),
        }
    }

    fn note(&mut self, a: &mut Phone, b: &mut Phone) {
        let t = (self.now_ms - self.start_ms) / 1000;
        let (afp, bfp) = (a.fingerprint, b.fingerprint);
        let describe = |p: &Phone, other: &[u8; 32]| {
            p.engine
                .as_ref()
                .map(|e| format!("{} out={}", e.describe_sessions(other), e.outbox_len()))
                .unwrap_or_default()
        };
        let state = (describe(a, &bfp), describe(b, &afp));
        if state != self.last {
            self.trace.push(format!(
                "{t:5} {}: {} || {}: {}",
                a.name, state.0, b.name, state.1
            ));
            self.last = state;
        }
        for (_, text) in &a.received[self.seen.0.min(a.received.len())..] {
            self.trace.push(format!("{t:5} {} got {text:?}", a.name));
        }
        for (_, text) in &b.received[self.seen.1.min(b.received.len())..] {
            self.trace.push(format!("{t:5} {} got {text:?}", b.name));
        }
        for e in &a.events[self.seen.2.min(a.events.len())..] {
            if !matches!(e, ContactEvent::InviteReady { .. }) {
                self.trace
                    .push(format!("{t:5} {} event {}", a.name, short_event(e)));
            }
        }
        for e in &b.events[self.seen.3.min(b.events.len())..] {
            if !matches!(e, ContactEvent::InviteReady { .. }) {
                self.trace
                    .push(format!("{t:5} {} event {}", b.name, short_event(e)));
            }
        }
        self.seen = (
            a.received.len(),
            b.received.len(),
            a.events.len(),
            b.events.len(),
        );
    }

    fn now(&self) -> u64 {
        self.now_ms / 1000
    }

    fn advance(&mut self, ms: u64) {
        self.now_ms += ms;
        *self.clock.lock().unwrap() = self.now_ms / 1000;
    }
}

fn short_event(e: &ContactEvent) -> &'static str {
    match e {
        ContactEvent::Added { .. } => "added",
        ContactEvent::InviteExpired { .. } => "invite expired",
        ContactEvent::InviteReady { .. } => "invite ready",
        ContactEvent::InviteFailed { .. } => "invite failed",
        ContactEvent::Confirmed { .. } => "confirmed",
    }
}

/// One phone: an engine persisted to its own file, which can be turned off
/// and on again.
struct Phone {
    name: &'static str,
    path: PathBuf,
    vault: SoftwareVault,
    engine: Option<Engine>,
    faults: Faults,
    rng: Rng,
    events: Vec<ContactEvent>,
    /// (from, text) for everything that arrived.
    received: Vec<([u8; 32], String)>,
    fingerprint: [u8; 32],
}

impl Phone {
    fn new(name: &'static str, world: &World, seed: u64, faults: Faults) -> Phone {
        let path = std::env::temp_dir().join(format!(
            "void-adding-{}-{seed}-{name}.voiddb",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let vault = SoftwareVault::from_raw([seed as u8 ^ name.len() as u8; 32]);
        let db = Database::create(
            FileBackend::new(&path),
            &vault,
            argon2::Params::TEST_ONLY_WEAK,
        )
        .unwrap();
        let (identity, seeds) = Identity::generate_with_seeds().unwrap();
        let fingerprint = identity.fingerprint();
        let mut rng = Rng::new(seed.wrapping_add(name.len() as u64 * 7919));
        let transport = Flaky {
            inner: MemoryTransport::new(world.relay.clone(), world.clock.clone()),
            rng: Rng::new(rng.next()),
            faults,
        };
        let mut engine = Engine::new_persisted(
            identity,
            &seeds,
            Settings::default(),
            Box::new(transport),
            SecurityMode::InsecureForTesting,
            world.now_ms,
            Box::new(db),
        )
        .unwrap();
        engine.set_relay(RELAY);
        Phone {
            name,
            path,
            vault,
            engine: Some(engine),
            faults,
            rng,
            events: Vec::new(),
            received: Vec::new(),
            fingerprint,
        }
    }

    fn engine(&mut self) -> &mut Engine {
        self.engine.as_mut().expect("the phone is on")
    }

    /// The app was killed, and opened again: everything in memory is gone,
    /// and the engine is rebuilt from the file.
    fn restart(&mut self, world: &World) {
        self.engine = None;
        let db = Database::open(FileBackend::new(&self.path), &self.vault).unwrap();
        let transport = Flaky {
            inner: MemoryTransport::new(world.relay.clone(), world.clock.clone()),
            rng: Rng::new(self.rng.next()),
            faults: self.faults,
        };
        let mut engine = Engine::restore(
            Box::new(db),
            Box::new(transport),
            SecurityMode::InsecureForTesting,
            world.now_ms,
        )
        .unwrap();
        engine.set_relay(RELAY);
        self.engine = Some(engine);
    }

    fn tick(&mut self, world: &World) {
        let now_ms = world.now_ms;
        let engine = self.engine();
        let outcome = engine.tick(now_ms).unwrap();
        let events = engine.take_contact_events();
        if let TickOutcome::Retrieved(messages) = outcome {
            for m in messages {
                self.received.push((m.contact_fingerprint, m.text));
            }
        }
        self.events.extend(events);
    }

    fn knows(&self, other: &Phone) -> bool {
        self.engine
            .as_ref()
            .is_some_and(|e| e.contact(&other.fingerprint).is_some())
    }

    fn got(&self, from: &Phone, text: &str) -> bool {
        self.received
            .iter()
            .any(|(fp, t)| fp == &from.fingerprint && t == text)
    }

    fn ready_fetch(&mut self, fetch_id: &QueueId) -> Option<[u8; 32]> {
        self.events.iter().find_map(|e| match e {
            ContactEvent::InviteReady {
                fetch_id: id,
                inviter_fingerprint,
                ..
            } if id == fetch_id => Some(*inviter_fingerprint),
            _ => None,
        })
    }

    fn confirmed_by(&self, other: &Phone) -> bool {
        self.events.iter().any(|e| {
            matches!(e, ContactEvent::Confirmed { contact_fingerprint } if contact_fingerprint == &other.fingerprint)
        })
    }
}

impl Drop for Phone {
    fn drop(&mut self) {
        self.engine = None;
        let _ = std::fs::remove_file(&self.path);
    }
}

/// What the person holding a phone does about one code they were shown.
struct Scan {
    link: String,
    fetch_id: Option<QueueId>,
    /// Set once they pressed "Connect" and it went through, or the app said
    /// they were already connected and they left it there.
    done: bool,
}

impl Scan {
    fn new(link: String) -> Scan {
        Scan {
            link,
            fetch_id: None,
            done: false,
        }
    }
}

/// Tunables for how messy a trial is.
#[derive(Clone, Copy)]
struct Mess {
    faults: Faults,
    /// Per mille per second while collecting: press Cancel, then scan again.
    cancel_and_rescan: u64,
    /// Per mille per second: the app is killed and reopened.
    restart: u64,
    /// Per mille per second: the phone is put away for a while.
    pocket: u64,
    /// For up to this many seconds.
    pocket_seconds: u64,
    /// How many times the usual time to allow: phones away most of the time
    /// take longer, without anything being wrong.
    patience: u64,
}

const CALM: Mess = Mess {
    faults: RELIABLE,
    cancel_and_rescan: 0,
    restart: 0,
    pocket: 0,
    pocket_seconds: 600,
    patience: 1,
};

/// One second of a person using `phone`: tick it, unless it is in their
/// pocket, and act on what it shows about `scan`.
fn act(phone: &mut Phone, scan: &mut Option<Scan>, world: &World, mess: Mess, again: bool) {
    if mess.restart > 0 && phone.rng.chance(mess.restart) {
        phone.restart(world);
        // The screen that was collecting the invitation is gone with the
        // app; the person scans the code again.
        if let Some(s) = scan.as_mut() {
            s.fetch_id = None;
        }
    }
    phone.tick(world);
    let Some(s) = scan.as_mut() else {
        return;
    };
    if s.done {
        return;
    }
    let now = world.now();
    let Some(fetch_id) = s.fetch_id else {
        s.fetch_id = Some(phone.engine().open_invite(&s.link, now).unwrap());
        return;
    };
    if let Some(inviter) = phone.ready_fetch(&fetch_id) {
        let result = if again {
            phone
                .engine()
                .confirm_invite_again(&fetch_id, "", "hello", now)
        } else {
            phone.engine().confirm_invite(&fetch_id, "", "hello", now)
        };
        match result {
            Ok(fp) => {
                assert_eq!(fp, inviter);
                s.done = true;
            }
            // Already connected: the screen says so, and they are.
            Err(ClientError::AlreadyConnected) => s.done = true,
            // The fetch went with a restart in the same second; scan again.
            Err(ClientError::NoSuchInvite) => s.fetch_id = None,
            Err(e) => panic!("{}: confirming failed: {e:?}", phone.name),
        }
        phone.events.retain(
            |e| !matches!(e, ContactEvent::InviteReady { fetch_id: id, .. } if id == &fetch_id),
        );
        return;
    }
    if let Some(e) = phone
        .events
        .iter()
        .find(|e| matches!(e, ContactEvent::InviteFailed { fetch_id: id, .. } if id == &fetch_id))
    {
        panic!(
            "{}: the invitation could not be collected: {e:?}",
            phone.name
        );
    }
    if mess.cancel_and_rescan > 0 && phone.rng.chance(mess.cancel_and_rescan) {
        phone.engine().cancel_fetch(&fetch_id);
        s.fetch_id = None;
    }
}

/// Run both phones for up to `seconds`, until `until` holds. Pocketed phones
/// skip their ticks for a while.
#[allow(clippy::too_many_arguments)]
fn run(
    world: &mut World,
    a: &mut Phone,
    a_scan: &mut Option<Scan>,
    b: &mut Phone,
    b_scan: &mut Option<Scan>,
    mess: Mess,
    again: bool,
    seconds: u64,
    until: impl Fn(&Phone, &Phone) -> bool,
) -> bool {
    let mut a_away = 0u64;
    let mut b_away = 0u64;
    for _ in 0..seconds {
        world.advance(TICK_MS);
        if a_away > 0 {
            a_away -= 1;
        } else {
            act(a, a_scan, world, mess, again);
            if mess.pocket > 0 && a.rng.chance(mess.pocket) {
                a_away = 30 + a.rng.below(mess.pocket_seconds);
            }
        }
        if b_away > 0 {
            b_away -= 1;
        } else {
            act(b, b_scan, world, mess, again);
            if mess.pocket > 0 && b.rng.chance(mess.pocket) {
                b_away = 30 + b.rng.below(mess.pocket_seconds);
            }
        }
        world.note(a, b);
        if until(a, b) {
            return true;
        }
    }
    false
}

/// Each side sends a message the other must receive. Proof that both ends
/// are on the same session, not just that each lists the other.
fn messages_flow(world: &mut World, a: &mut Phone, b: &mut Phone, mess: Mess, tag: &str) -> bool {
    let to_b = format!("{tag}: {} to {}", a.name, b.name);
    let to_a = format!("{tag}: {} to {}", b.name, a.name);
    let (a_fp, b_fp) = (a.fingerprint, b.fingerprint);
    a.engine().send(&b_fp, &to_b, world.now()).unwrap();
    b.engine().send(&a_fp, &to_a, world.now()).unwrap();
    let t = (world.now_ms - world.start_ms) / 1000;
    world.trace.push(format!("{t:5} sent {tag}"));
    run(
        world,
        a,
        &mut None,
        b,
        &mut None,
        mess,
        false,
        60 * 60 * mess.patience,
        |a, b| b.got(a, &to_b) && a.got(b, &to_a),
    )
}

/// Ada shows a code; Bea scans it. Returns whether they ended up able to
/// talk.
fn show_and_scan(seed: u64, mess: Mess) -> Result<(), String> {
    let mut world = World::new();
    let mut ada = Phone::new("ada", &world, seed, mess.faults);
    let mut bea = Phone::new("bea", &world, seed, mess.faults);
    let link = ada
        .engine()
        .create_invite(RELAY.as_bytes(), "Ada", "Bea", world.now(), DAY)
        .unwrap()
        .link;
    // Scanned straight away, while the code is still being parked.
    let mut bea_scan = Some(Scan::new(link));
    let joined = run(
        &mut world,
        &mut ada,
        &mut None,
        &mut bea,
        &mut bea_scan,
        mess,
        false,
        2 * 60 * 60 * mess.patience,
        |a, b| a.knows(b) && b.confirmed_by(a),
    );
    if !joined {
        return Err(format!(
            "never connected: ada knows bea {}, bea knows ada {}, bea heard back {}",
            ada.knows(&bea),
            bea.knows(&ada),
            bea.confirmed_by(&ada)
        ));
    }
    if !messages_flow(&mut world, &mut ada, &mut bea, mess, "after") {
        return Err("connected, but messages did not get through".into());
    }
    Ok(())
}

/// Both create a code and both scan the other's, at once.
fn scan_each_other(seed: u64, mess: Mess, again: bool) -> Result<(), String> {
    let mut world = World::new();
    let mut ada = Phone::new("ada", &world, seed, mess.faults);
    let mut bea = Phone::new("bea", &world, seed, mess.faults);
    let now = world.now();
    let ada_link = ada
        .engine()
        .create_invite(RELAY.as_bytes(), "Ada", "", now, DAY)
        .unwrap()
        .link;
    let bea_link = bea
        .engine()
        .create_invite(RELAY.as_bytes(), "Bea", "", now, DAY)
        .unwrap()
        .link;
    let mut ada_scan = Some(Scan::new(bea_link));
    let mut bea_scan = Some(Scan::new(ada_link));
    let done = run(
        &mut world,
        &mut ada,
        &mut ada_scan,
        &mut bea,
        &mut bea_scan,
        mess,
        again,
        2 * 60 * 60 * mess.patience,
        |a, b| a.knows(b) && b.knows(a),
    );
    if !done {
        return Err("never connected".into());
    }
    // Whatever crossed, both end up on one session.
    for round in 0..2 {
        if !messages_flow(
            &mut world,
            &mut ada,
            &mut bea,
            mess,
            &format!("round {round}"),
        ) {
            return Err(format!(
                "messages did not get through, round {round}\n{}",
                world.trace.join("\n")
            ));
        }
    }
    Ok(())
}

/// Bea scans Ada's code and connects, but Ada withdraws the code before Bea's
/// half arrives — so Bea holds a session Ada never will. They try again: the
/// other way round when `reverse`, the same way otherwise.
fn retry_after_an_unanswered_attempt(seed: u64, mess: Mess, reverse: bool) -> Result<(), String> {
    let mut world = World::new();
    let mut ada = Phone::new("ada", &world, seed, mess.faults);
    let mut bea = Phone::new("bea", &world, seed, mess.faults);
    let invite = ada
        .engine()
        .create_invite(RELAY.as_bytes(), "Ada", "Bea", world.now(), DAY)
        .unwrap();
    let mut bea_scan = Some(Scan::new(invite.link.clone()));
    // Ada's phone stays in her pocket while Bea connects.
    let mut connected = false;
    for _ in 0..2 * 60 * 60 {
        world.advance(TICK_MS);
        act(&mut bea, &mut bea_scan, &world, CALM, false);
        if bea_scan.as_ref().is_some_and(|s| s.done) {
            connected = true;
            break;
        }
        // Ada's code has to be parked before Bea can collect it.
        if world.now_ms % 5000 == 0 {
            ada.tick(&world);
        }
    }
    assert!(connected, "Bea should have connected with the first code");
    // Ada gives up on it before collecting Bea's handshake.
    ada.engine().cancel_invite(&invite.id);
    assert!(!bea.engine().has_heard_from(&ada.fingerprint));

    let joined = if reverse {
        let link = bea
            .engine()
            .create_invite(RELAY.as_bytes(), "Bea", "Ada", world.now(), DAY)
            .unwrap()
            .link;
        let mut ada_scan = Some(Scan::new(link));
        run(
            &mut world,
            &mut ada,
            &mut ada_scan,
            &mut bea,
            &mut None,
            mess,
            false,
            2 * 60 * 60 * mess.patience,
            |a, b| a.knows(b) && b.knows(a) && a.confirmed_by(b),
        )
    } else {
        let link = ada
            .engine()
            .create_invite(RELAY.as_bytes(), "Ada", "Bea", world.now(), DAY)
            .unwrap()
            .link;
        let mut bea_scan = Some(Scan::new(link));
        run(
            &mut world,
            &mut ada,
            &mut None,
            &mut bea,
            &mut bea_scan,
            mess,
            false,
            2 * 60 * 60 * mess.patience,
            |a, b| a.knows(b) && b.confirmed_by(a),
        )
    };
    if !joined {
        return Err("the second attempt never connected".into());
    }
    for round in 0..2 {
        if !messages_flow(
            &mut world,
            &mut ada,
            &mut bea,
            mess,
            &format!("round {round}"),
        ) {
            return Err(format!("messages did not get through, round {round}"));
        }
    }
    Ok(())
}

/// Bea connects, and before Ada's phone has picked up her half, Ada shows a
/// second code and Bea connects with that too. Ada collects both handshakes
/// when she gets back.
fn second_code_while_the_first_is_pending(seed: u64, mess: Mess) -> Result<(), String> {
    let mut world = World::new();
    let mut ada = Phone::new("ada", &world, seed, mess.faults);
    let mut bea = Phone::new("bea", &world, seed, mess.faults);
    for round in 0..2 {
        let invite = ada
            .engine()
            .create_invite(RELAY.as_bytes(), "Ada", "Bea", world.now(), DAY)
            .unwrap();
        let link = invite.link;
        // Ada keeps Void open until the code is ready, then pockets her phone.
        for _ in 0..3600 {
            world.advance(TICK_MS);
            ada.tick(&world);
            if ada.engine().invite_upload_remaining(&invite.id) == Some(0) {
                break;
            }
        }
        let mut bea_scan = Some(Scan::new(link));
        for _ in 0..30 * 60 {
            world.advance(TICK_MS);
            act(&mut bea, &mut bea_scan, &world, CALM, false);
            if bea_scan.as_ref().is_some_and(|s| s.done) && bea.engine().outbox_len() == 0 {
                break;
            }
        }
        assert!(
            bea_scan.as_ref().is_some_and(|s| s.done),
            "round {round}: Bea should have connected"
        );
    }
    let joined = run(
        &mut world,
        &mut ada,
        &mut None,
        &mut bea,
        &mut None,
        mess,
        false,
        2 * 60 * 60 * mess.patience,
        |a, b| a.knows(b) && b.confirmed_by(a),
    );
    if !joined {
        return Err(format!(
            "never connected: ada knows bea {}, bea heard back {}\n{}",
            ada.knows(&bea),
            bea.confirmed_by(&ada),
            world.trace.join("\n")
        ));
    }
    for round in 0..2 {
        if !messages_flow(
            &mut world,
            &mut ada,
            &mut bea,
            mess,
            &format!("round {round}"),
        ) {
            return Err(format!(
                "messages did not get through, round {round}\n{}",
                world.trace.join("\n")
            ));
        }
    }
    Ok(())
}

#[test]
#[ignore]
fn many_second_codes() {
    let n: u64 = std::env::var("N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(40);
    for seed in 0..n {
        let mut rng = Rng::new(seed ^ 0xA5A5_5A5A);
        let mess = Mess {
            faults: Faults {
                lost_requests: rng.below(120),
                lost_answers: rng.below(120),
                old_relay: false,
            },
            cancel_and_rescan: 0,
            restart: if rng.chance(300) { rng.below(8) } else { 0 },
            pocket: if rng.chance(300) { rng.below(6) } else { 0 },
            pocket_seconds: 1200,
            patience: 4,
        };
        if let Err(e) = second_code_while_the_first_is_pending(seed, mess) {
            panic!(
                "seed {seed} restart {} pocket {}: {e}",
                mess.restart, mess.pocket
            );
        }
    }
}

#[test]
fn a_code_scanned_straight_away_connects_and_the_scanner_hears_back() {
    show_and_scan(1, CALM).unwrap();
}

#[test]
fn lost_answers_do_not_lose_the_invitation_or_the_handshake() {
    // One exchange in six loses its answer after the relay acted on it. Every
    // record of the parked invitation and of the handshake is collected
    // through that.
    let mess = Mess {
        faults: Faults {
            lost_requests: 80,
            lost_answers: 160,
            old_relay: false,
        },
        ..CALM
    };
    for seed in 10..14 {
        show_and_scan(seed, mess).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
    }
}

#[test]
fn a_relay_not_yet_updated_still_works() {
    // The app updated before the relay: it notices, and collects the old way.
    let mess = Mess {
        faults: Faults {
            old_relay: true,
            ..RELIABLE
        },
        ..CALM
    };
    for seed in 15..17 {
        show_and_scan(seed, mess).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        scan_each_other(seed, mess, false).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
    }
}

#[test]
fn cancelling_and_scanning_again_picks_up_where_it_left_off() {
    let mess = Mess {
        cancel_and_rescan: 150,
        ..CALM
    };
    for seed in 20..24 {
        show_and_scan(seed, mess).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
    }
}

#[test]
fn restarts_in_the_middle_do_not_lose_anything() {
    let mess = Mess {
        restart: 25,
        ..CALM
    };
    for seed in 30..34 {
        show_and_scan(seed, mess).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
    }
}

#[test]
fn scanning_each_other_at_once_settles_on_one_session() {
    for seed in 40..46 {
        scan_each_other(seed, CALM, false).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        scan_each_other(seed + 100, CALM, true).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
    }
}

#[test]
fn scanning_each_other_with_a_phone_away_for_long_spells_still_settles() {
    // The case a fixed grace period got wrong: one phone away for many
    // minutes with a message still queued on the session the two are
    // leaving. The other keeps that session until it has read it in full.
    let mess = Mess {
        faults: Faults {
            lost_requests: 40,
            lost_answers: 40,
            old_relay: false,
        },
        pocket: 4,
        pocket_seconds: 1200,
        patience: 6,
        ..CALM
    };
    for seed in 80..92 {
        scan_each_other(seed, mess, seed % 2 == 0).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
    }
}

#[test]
fn an_unanswered_attempt_can_be_retried_either_way_round() {
    for seed in 50..54 {
        retry_after_an_unanswered_attempt(seed, CALM, true)
            .unwrap_or_else(|e| panic!("seed {seed}, reversed: {e}"));
        retry_after_an_unanswered_attempt(seed, CALM, false)
            .unwrap_or_else(|e| panic!("seed {seed}, same way: {e}"));
    }
}

#[test]
fn a_second_code_while_the_first_handshake_waits_settles() {
    for seed in 60..64 {
        second_code_while_the_first_is_pending(seed, CALM)
            .unwrap_or_else(|e| panic!("seed {seed}: {e}"));
    }
}

#[test]
fn an_existing_contact_is_asked_about_before_connecting_again() {
    let mut world = World::new();
    let mut ada = Phone::new("ada", &world, 70, RELIABLE);
    let mut bea = Phone::new("bea", &world, 70, RELIABLE);
    show_and_scan_in(&mut world, &mut ada, &mut bea);
    // A second code from Ada, scanned by Bea, who hears from Ada already.
    let link = ada
        .engine()
        .create_invite(RELAY.as_bytes(), "Ada", "Bea", world.now(), DAY)
        .unwrap()
        .link;
    let fetch = bea.engine().open_invite(&link, world.now()).unwrap();
    let ready = run(
        &mut world,
        &mut ada,
        &mut None,
        &mut bea,
        &mut None,
        CALM,
        false,
        600,
        |_, b| {
            b.events.iter().any(
                |e| matches!(e, ContactEvent::InviteReady { fetch_id, .. } if fetch_id == &fetch),
            )
        },
    );
    assert!(ready);
    let now = world.now();
    assert_eq!(
        bea.engine().confirm_invite(&fetch, "", "", now),
        Err(ClientError::AlreadyConnected)
    );
    // Asked, and told to go ahead: the old session becomes a standby, and
    // both ends settle.
    bea.engine()
        .confirm_invite_again(&fetch, "", "", now)
        .unwrap();
    for round in 0..2 {
        assert!(messages_flow(
            &mut world,
            &mut ada,
            &mut bea,
            CALM,
            &format!("round {round}")
        ));
    }
}

fn show_and_scan_in(world: &mut World, ada: &mut Phone, bea: &mut Phone) {
    let link = ada
        .engine()
        .create_invite(RELAY.as_bytes(), "Ada", "Bea", world.now(), DAY)
        .unwrap()
        .link;
    let mut scan = Some(Scan::new(link));
    assert!(run(
        world,
        ada,
        &mut None,
        bea,
        &mut scan,
        CALM,
        false,
        3600,
        |a, b| a.knows(b) && b.confirmed_by(a),
    ));
    assert!(messages_flow(world, ada, bea, CALM, "first"));
}

/// Randomised trials mixing everything above.
#[test]
fn randomised_trials_all_connect() {
    let trials: u64 = std::env::var("VOID_CONTACT_TRIALS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(12);
    let first: u64 = std::env::var("VOID_CONTACT_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1_000);
    let threads = std::thread::available_parallelism()
        .map(|n| n.get() as u64)
        .unwrap_or(4)
        .min(trials.max(1));
    let failures = Arc::new(Mutex::new(Vec::new()));
    let done = Arc::new(Mutex::new(0u64));
    let started = std::time::Instant::now();
    std::thread::scope(|scope| {
        for t in 0..threads {
            let failures = Arc::clone(&failures);
            let done = Arc::clone(&done);
            scope.spawn(move || {
                let mut seed = first + t;
                while seed < first + trials {
                    let outcome = std::panic::catch_unwind(|| trial(seed));
                    let result = match outcome {
                        Ok(r) => r,
                        Err(p) => Err(p
                            .downcast_ref::<String>()
                            .cloned()
                            .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                            .unwrap_or_else(|| "panicked".into())),
                    };
                    if let Err(e) = result {
                        failures.lock().unwrap().push((seed, e));
                    }
                    let mut n = done.lock().unwrap();
                    *n += 1;
                    if *n % 500 == 0 {
                        eprintln!("{} trials, {:?}", *n, started.elapsed());
                    }
                    seed += threads;
                }
            });
        }
    });
    let failures = failures.lock().unwrap();
    eprintln!(
        "{trials} randomised trials in {:?}: {} failed",
        started.elapsed(),
        failures.len()
    );
    assert!(
        failures.is_empty(),
        "failed trials (seed, why): {:?}",
        &failures[..failures.len().min(20)]
    );
}

/// One randomised trial: a scenario and a level of mess, both drawn from the
/// seed.
fn trial(seed: u64) -> Result<(), String> {
    let mut rng = Rng::new(seed ^ 0xA5A5_5A5A);
    let mess = Mess {
        faults: Faults {
            lost_requests: rng.below(120),
            lost_answers: rng.below(120),
            old_relay: false,
        },
        cancel_and_rescan: if rng.chance(300) { rng.below(60) } else { 0 },
        restart: if rng.chance(300) { rng.below(8) } else { 0 },
        pocket: if rng.chance(300) { rng.below(6) } else { 0 },
        pocket_seconds: if rng.chance(500) { 600 } else { 1200 },
        patience: 4,
    };
    let scenario = rng.below(10);
    let label = |r: Result<(), String>, name: &str| r.map_err(|e| format!("{name}: {e}"));
    match scenario {
        0..=4 => label(show_and_scan(seed, mess), "show and scan"),
        5 | 6 => label(
            scan_each_other(seed, mess, rng.chance(500)),
            "scan each other",
        ),
        7 => label(
            retry_after_an_unanswered_attempt(seed, mess, true),
            "retry reversed",
        ),
        8 => label(
            retry_after_an_unanswered_attempt(seed, mess, false),
            "retry same way",
        ),
        _ => label(
            second_code_while_the_first_is_pending(seed, mess),
            "second code",
        ),
    }
}

#[test]
#[ignore]
fn many_crossings() {
    let n: u64 = std::env::var("N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(40);
    let mess = Mess {
        faults: Faults {
            lost_requests: 60,
            lost_answers: 60,
            old_relay: false,
        },
        pocket: 5,
        pocket_seconds: 1200,
        patience: 6,
        ..CALM
    };
    for seed in 0..n {
        if let Err(e) = scan_each_other(seed, mess, seed % 2 == 0) {
            panic!("seed {seed}: {e}");
        }
    }
}

#[test]
#[ignore]
fn debug_crossing() {
    let seed: u64 = std::env::var("SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(44);
    let mut world = World::new();
    let mut ada = Phone::new("ada", &world, seed, RELIABLE);
    let mut bea = Phone::new("bea", &world, seed, RELIABLE);
    let now = world.now();
    let ada_link = ada
        .engine()
        .create_invite(RELAY.as_bytes(), "Ada", "", now, DAY)
        .unwrap()
        .link;
    let bea_link = bea
        .engine()
        .create_invite(RELAY.as_bytes(), "Bea", "", now, DAY)
        .unwrap()
        .link;
    let mut ada_scan = Some(Scan::new(bea_link));
    let mut bea_scan = Some(Scan::new(ada_link));
    let mut last = (String::new(), String::new());
    let (afp, bfp) = (ada.fingerprint, bea.fingerprint);
    let mut sent = false;
    for second in 0..4 * 3600u64 {
        world.advance(TICK_MS);
        let ea = ada.events.len();
        let eb = bea.events.len();
        let ra = ada.received.len();
        let rb = bea.received.len();
        act(&mut ada, &mut ada_scan, &world, CALM, false);
        act(&mut bea, &mut bea_scan, &world, CALM, false);
        let now_state = (
            ada.engine().describe_sessions(&bfp),
            bea.engine().describe_sessions(&afp),
        );
        for e in &ada.events[ea..] {
            eprintln!("{second:5} ada event {e:?}");
        }
        for e in &bea.events[eb..] {
            eprintln!("{second:5} bea event {e:?}");
        }
        for m in &ada.received[ra..] {
            eprintln!("{second:5} ada got {:?}", m.1);
        }
        for m in &bea.received[rb..] {
            eprintln!("{second:5} bea got {:?}", m.1);
        }
        if now_state != last {
            eprintln!(
                "{second:5} ada: {}\n      bea: {}",
                now_state.0, now_state.1
            );
            last = now_state;
        }
        let both = ada.knows(&bea) && bea.knows(&ada);
        if both && !sent {
            sent = true;
            ada.engine().send(&bfp, "a1", world.now()).unwrap();
            bea.engine().send(&afp, "b1", world.now()).unwrap();
        }
        if sent && second % 300 == 0 {
            ada.engine()
                .send(&bfp, &format!("a{second}"), world.now())
                .unwrap();
            bea.engine()
                .send(&afp, &format!("b{second}"), world.now())
                .unwrap();
        }
    }
}
