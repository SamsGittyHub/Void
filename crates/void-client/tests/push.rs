//! Push registration and wake hints (D-052), end to end through a relay.

use std::sync::{Arc, Mutex};

use void_client::engine::{ContactEvent, Engine, SecurityMode, TickOutcome};
use void_client::transport::MemoryTransport;
use void_client::ClientError;
use void_crypto::argon2;
use void_proto::identity::Identity;
use void_proto::push::WakeKind;
use void_proto::record::PAD_INTERVAL_MS;
use void_relay::push::PushTarget;
use void_relay::server::{PushSender, Relay};
use void_relay::store::Config;
use void_store::db::{Database, MemoryBackend};
use void_store::model::Settings;
use void_store::vault::SoftwareVault;

/// Pushes the relay would have sent: (alert token, kind).
#[derive(Clone, Default)]
struct Pushes(Arc<Mutex<Vec<Sent>>>);

/// One push: the alert token it went to, and what for.
type Sent = (Vec<u8>, WakeKind);

impl PushSender for Pushes {
    fn wake(&self, target: &PushTarget, kind: WakeKind, _delay_seconds: u64) {
        self.0
            .lock()
            .unwrap()
            .push((target.alert_token.clone(), kind));
    }
}

impl Pushes {
    fn take(&self) -> Vec<(Vec<u8>, WakeKind)> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

fn relay(pushes: &Pushes) -> Arc<Relay> {
    Arc::new(Relay::new(Config::default(), Box::new(pushes.clone())))
}

fn persisted(relay: &Arc<Relay>, clock: &Arc<Mutex<u64>>, seed: u8) -> Engine {
    let (identity, seeds) = Identity::generate_with_seeds().unwrap();
    let _ = seed;
    let vault = SoftwareVault::from_raw([seed; 32]);
    let db =
        Database::create(MemoryBackend::new(), &vault, argon2::Params::TEST_ONLY_WEAK).unwrap();
    let mut engine = Engine::new_persisted(
        identity,
        &seeds,
        Settings::default(),
        Box::new(MemoryTransport::new(Arc::clone(relay), Arc::clone(clock))),
        SecurityMode::InsecureForTesting,
        0,
        Box::new(db),
    )
    .unwrap();
    engine.set_relay("relay.onion");
    engine
}

/// Connect `invitee` to `inviter` through a link, the way the apps do.
/// Returns (inviter's fingerprint as the invitee sees it, invitee's).
fn connect(
    inviter: &mut Engine,
    invitee: &mut Engine,
    t: &mut u64,
) -> Result<([u8; 32], [u8; 32]), ClientError> {
    let invite = inviter
        .create_invite(b"relay.onion", "", "Them", *t / 1000, 86_400)
        .unwrap();
    let fetch = invitee.open_invite(&invite.link, *t / 1000).unwrap();
    let mut ready = None;
    for _ in 0..600 {
        let _ = inviter.tick(*t);
        let _ = invitee.tick(*t);
        for e in invitee.take_contact_events() {
            if let ContactEvent::InviteReady {
                fetch_id,
                inviter_fingerprint,
                ..
            } = e
            {
                if fetch_id == fetch {
                    ready = Some(inviter_fingerprint);
                }
            }
        }
        *t += PAD_INTERVAL_MS;
        if ready.is_some() {
            break;
        }
    }
    let inviter_fp = ready.expect("the invitation became ready");
    match invitee.confirm_invite(&fetch, "Inviter", "hello", *t / 1000) {
        // Already a contact of theirs: reconnecting is deliberate, as the
        // apps ask.
        Err(ClientError::AlreadyConnected) => {
            invitee.confirm_invite_again(&fetch, "Inviter", "hello", *t / 1000)?;
        }
        other => {
            other?;
        }
    }
    let invitee_fp = invitee.fingerprint();
    let mut added = false;
    for _ in 0..600 {
        let _ = inviter.tick(*t);
        let _ = invitee.tick(*t);
        if inviter
            .take_contact_events()
            .iter()
            .any(|e| matches!(e, ContactEvent::Added { contact_fingerprint, .. } if *contact_fingerprint == invitee_fp))
        {
            added = true;
        }
        *t += PAD_INTERVAL_MS;
        if added && invitee.has_heard_from(&inviter_fp) {
            break;
        }
    }
    assert!(added, "the inviter accepted the handshake");
    Ok((inviter_fp, invitee_fp))
}

fn deliver(from: &mut Engine, to: &mut Engine, fp_of_to: &[u8; 32], text: &str, t: &mut u64) {
    from.send(fp_of_to, text, *t / 1000).unwrap();
    let mut got = false;
    for _ in 0..200 {
        let _ = from.tick(*t);
        if let Ok(TickOutcome::Retrieved(msgs)) = to.tick(*t) {
            got |= msgs.iter().any(|m| m.text == text);
        }
        *t += PAD_INTERVAL_MS;
        if got {
            return;
        }
    }
    panic!("{text:?} never arrived");
}

#[test]
fn a_registered_phone_is_woken_for_messages_and_calls_only() {
    let pushes = Pushes::default();
    let relay = relay(&pushes);
    let clock = Arc::new(Mutex::new(1_000_000u64));
    let mut ada = persisted(&relay, &clock, 21);
    let mut bea = persisted(&relay, &clock, 22);
    let mut t = 1_000_000_000u64;
    let (ada_fp, bea_fp) = connect(&mut ada, &mut bea, &mut t).unwrap();
    pushes.take();

    // Bea's phone registers once it ticks with tokens.
    bea.set_push_tokens(&[0xB1; 32], &[0xB2; 32], false);
    assert!(!bea.push_registered());
    let _ = bea.tick(t);
    assert!(bea.push_registered());
    assert_eq!(relay.push_registrations(), 1);

    // A message wakes Bea's phone, once, as "a message"…
    deliver(&mut ada, &mut bea, &bea_fp, "wake up", &mut t);
    let woken = pushes.take();
    assert_eq!(woken, vec![(vec![0xB1; 32], WakeKind::Message)]);

    // …Bea's delivered receipt back to Ada wakes nobody (Ada has no tokens,
    // and a receipt carries no hint)…
    for _ in 0..30 {
        let _ = ada.tick(t);
        let _ = bea.tick(t);
        t += PAD_INTERVAL_MS;
    }
    assert!(pushes.take().is_empty());

    // …and a call rings it.
    ada.place_call(
        &bea_fp,
        "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz234567.onion",
        443,
        false,
        t / 1000,
    )
    .unwrap();
    let mut rang = false;
    for _ in 0..30 {
        let _ = ada.tick(t);
        rang |= pushes.take().iter().any(|(_, k)| *k == WakeKind::Call);
        t += PAD_INTERVAL_MS;
        if rang {
            break;
        }
    }
    assert!(rang, "the offer rang Bea's phone");

    // Turning pushes off stops renewing; the registration is not renewed.
    bea.set_push_tokens(&[], &[], false);
    assert!(!bea.push_registered());
    let _ = ada_fp;
}

#[test]
fn a_new_contact_renews_the_registration() {
    let pushes = Pushes::default();
    let relay = relay(&pushes);
    let clock = Arc::new(Mutex::new(1_000_000u64));
    let mut ada = persisted(&relay, &clock, 31);
    let mut bea = persisted(&relay, &clock, 32);
    let mut t = 1_000_000_000u64;
    // Bea registers before she has any contacts.
    bea.set_push_tokens(&[0xC1; 32], &[], true);
    let _ = bea.tick(t);
    assert!(bea.push_registered());
    let (_, bea_fp) = connect(&mut ada, &mut bea, &mut t).unwrap();
    pushes.take();
    // The registration was renewed with the new contact's mailboxes, so a
    // message to her wakes her.
    deliver(&mut ada, &mut bea, &bea_fp, "new friend", &mut t);
    assert_eq!(pushes.take(), vec![(vec![0xC1; 32], WakeKind::Message)]);
}

#[test]
fn cover_wakes_nobody_even_with_a_hint() {
    let pushes = Pushes::default();
    let relay = relay(&pushes);
    let clock = Arc::new(Mutex::new(1_000_000u64));
    let mut ada = persisted(&relay, &clock, 31);
    let mut bea = persisted(&relay, &clock, 32);
    let mut t = 1_000_000_000u64;
    connect(&mut ada, &mut bea, &mut t).unwrap();
    bea.set_push_tokens(&[0xD1; 32], &[0xD2; 32], false);
    ada.set_push_tokens(&[0xA1; 32], &[0xA2; 32], false);
    let _ = bea.tick(t);
    let _ = ada.tick(t);
    assert_eq!(relay.push_registrations(), 2);
    pushes.take();
    // Some 600 cover deposits each, nothing to say: about 50 carry a hint
    // each, into cover mailboxes no phone registers.
    for _ in 0..600 {
        let _ = ada.tick(t);
        let _ = bea.tick(t);
        t += PAD_INTERVAL_MS;
    }
    assert!(pushes.take().is_empty(), "cover woke a phone");
}
