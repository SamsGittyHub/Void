//! Delivery and read receipts (D-051), end to end through a relay.

use std::sync::{Arc, Mutex};

use void_client::engine::{ContactEvent, Engine, SecurityMode, TickOutcome};
use void_client::transport::MemoryTransport;
use void_client::ClientError;
use void_crypto::argon2;
use void_proto::identity::Identity;
use void_proto::record::PAD_INTERVAL_MS;
use void_relay::server::{NoPush, Relay};
use void_relay::store::Config;
use void_store::db::{Database, MemoryBackend};
use void_store::model::{DeliveryState, Settings};
use void_store::vault::SoftwareVault;

fn relay() -> Arc<Relay> {
    Arc::new(Relay::new(Config::default(), Box::new(NoPush)))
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

/// Tick both until `done`, or panic after `slots`.
fn run(
    a: &mut Engine,
    b: &mut Engine,
    t: &mut u64,
    slots: u64,
    mut done: impl FnMut(&mut Engine, &mut Engine) -> bool,
) {
    for _ in 0..slots {
        let _ = a.tick(*t);
        let _ = b.tick(*t);
        if done(a, b) {
            return;
        }
        *t += PAD_INTERVAL_MS;
    }
    panic!("did not finish within {slots} slots");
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

fn state_of(engine: &Engine, fp: &[u8; 32], body: &str) -> DeliveryState {
    engine
        .messages(fp)
        .unwrap()
        .into_iter()
        .find(|m| m.body == body)
        .expect("the message is stored")
        .delivery
}

#[test]
fn a_message_is_marked_delivered_then_read() {
    let relay = relay();
    let clock = Arc::new(Mutex::new(1_000_000u64));
    let mut ada = persisted(&relay, &clock, 11);
    let mut bea = persisted(&relay, &clock, 12);
    let mut t = 1_000_000_000u64;
    let (ada_fp, bea_fp) = connect(&mut ada, &mut bea, &mut t).unwrap();

    deliver(&mut ada, &mut bea, &bea_fp, "did this arrive?", &mut t);
    run(&mut bea, &mut ada, &mut t, 300, |_, a| {
        state_of(a, &bea_fp, "did this arrive?") == DeliveryState::Collected
    });
    assert_eq!(
        state_of(&bea, &ada_fp, "did this arrive?"),
        DeliveryState::Received
    );

    // Bea opens the conversation.
    assert_eq!(bea.mark_read(&ada_fp).unwrap(), 1);
    assert_eq!(bea.mark_read(&ada_fp).unwrap(), 0, "once only");
    assert_eq!(
        state_of(&bea, &ada_fp, "did this arrive?"),
        DeliveryState::Read
    );
    run(&mut bea, &mut ada, &mut t, 300, |_, a| {
        state_of(a, &bea_fp, "did this arrive?") == DeliveryState::Read
    });
    assert!(ada
        .take_contact_events()
        .iter()
        .any(|e| matches!(e, ContactEvent::Changed { contact_fingerprint } if *contact_fingerprint == bea_fp)));
}

#[test]
fn turning_read_receipts_off_stops_them_both_ways() {
    let relay = relay();
    let clock = Arc::new(Mutex::new(1_000_000u64));
    let mut ada = persisted(&relay, &clock, 13);
    let mut bea = persisted(&relay, &clock, 14);
    let mut t = 1_000_000_000u64;
    let (ada_fp, bea_fp) = connect(&mut ada, &mut bea, &mut t).unwrap();
    assert!(bea.read_receipts(), "on by default");

    // Bea turns them off: Ada learns her message arrived, never that it
    // was read.
    bea.set_read_receipts(false);
    deliver(&mut ada, &mut bea, &bea_fp, "private reader", &mut t);
    bea.mark_read(&ada_fp).unwrap();
    run(&mut bea, &mut ada, &mut t, 300, |_, a| {
        state_of(a, &bea_fp, "private reader") == DeliveryState::Collected
    });
    for _ in 0..60 {
        let _ = bea.tick(t);
        let _ = ada.tick(t);
        t += PAD_INTERVAL_MS;
    }
    assert_eq!(
        state_of(&ada, &bea_fp, "private reader"),
        DeliveryState::Collected
    );

    // And Bea does not see Ada's either, though Ada sends them.
    deliver(&mut bea, &mut ada, &ada_fp, "and back", &mut t);
    ada.mark_read(&bea_fp).unwrap();
    for _ in 0..120 {
        let _ = ada.tick(t);
        let _ = bea.tick(t);
        t += PAD_INTERVAL_MS;
    }
    assert_eq!(
        state_of(&bea, &ada_fp, "and back"),
        DeliveryState::Collected
    );

    // The setting survives being written and read back.
    let s = void_store::model::Settings {
        read_receipts: false,
        ..Default::default()
    };
    assert!(
        !void_store::model::Settings::decode(&s.encode())
            .unwrap()
            .read_receipts
    );
}
