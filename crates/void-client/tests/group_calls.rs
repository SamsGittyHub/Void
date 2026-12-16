//! Group calls (D-053): a host, legs, rosters and the cap, through a relay.

use std::sync::{Arc, Mutex};

use void_client::engine::{CallEvent, ContactEvent, Engine, SecurityMode};
use void_client::transport::MemoryTransport;
use void_client::ClientError;
use void_crypto::argon2;
use void_proto::identity::Identity;
use void_proto::record::PAD_INTERVAL_MS;
use void_relay::server::{NoPush, Relay};
use void_relay::store::Config;
use void_store::db::{Database, MemoryBackend};
use void_store::model::Settings;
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

const ONION: &str = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz234567.onion";

/// Tick everyone for `slots`, gathering each one's call events.
fn run(engines: &mut [&mut Engine], t: &mut u64, slots: u64) -> Vec<Vec<CallEvent>> {
    let mut events: Vec<Vec<CallEvent>> = engines.iter().map(|_| Vec::new()).collect();
    for _ in 0..slots {
        for (i, e) in engines.iter_mut().enumerate() {
            let _ = e.tick(*t);
            events[i].extend(e.take_call_events());
        }
        *t += PAD_INTERVAL_MS;
    }
    events
}

#[test]
fn a_host_adds_people_and_everyone_learns_who_is_on() {
    let relay = relay();
    let clock = Arc::new(Mutex::new(1_000_000u64));
    let mut ada = persisted(&relay, &clock, 41);
    let mut bea = persisted(&relay, &clock, 42);
    let mut cy = persisted(&relay, &clock, 43);
    let mut t = 1_000_000_000u64;
    let (ada_at_bea, bea_fp) = connect(&mut ada, &mut bea, &mut t).unwrap();
    let (ada_at_cy, cy_fp) = connect(&mut ada, &mut cy, &mut t).unwrap();
    ada.rename_contact(&bea_fp, "Bea").unwrap();
    ada.rename_contact(&cy_fp, "Cy").unwrap();

    // Only someone hosting a call can add to it.
    assert_eq!(ada.call_room(), 0);
    assert!(matches!(
        ada.add_to_call(&cy_fp, ONION, 1, t / 1000),
        Err(ClientError::NoSuchCall)
    ));

    // Ada calls Bea; Bea answers.
    ada.place_call(&bea_fp, ONION, 1, false, t / 1000).unwrap();
    assert_eq!(
        ada.call_room(),
        6,
        "eight on a voice call, the host included"
    );
    let ev = run(&mut [&mut ada, &mut bea, &mut cy], &mut t, 30);
    assert!(ev[1]
        .iter()
        .any(|e| matches!(e, CallEvent::Incoming(c) if !c.group)));
    bea.answer_call(&ada_at_bea).unwrap();
    assert!(ada.mark_call_connected(&bea_fp));

    // Ada adds Cy: Cy's phone rings for a group call.
    ada.add_to_call(&cy_fp, ONION, 2, t / 1000).unwrap();
    assert!(matches!(
        ada.add_to_call(&cy_fp, ONION, 2, t / 1000),
        Err(ClientError::CallInProgress)
    ));
    let ev = run(&mut [&mut ada, &mut bea, &mut cy], &mut t, 30);
    assert!(ev[2]
        .iter()
        .any(|e| matches!(e, CallEvent::Incoming(c) if c.group)));
    cy.answer_call(&ada_at_cy).unwrap();
    assert!(ada.mark_call_connected(&cy_fp));

    // Each hears from Ada who else is on: the other, by Ada's name for them.
    let ev = run(&mut [&mut ada, &mut bea, &mut cy], &mut t, 30);
    let roster = |events: &[CallEvent]| -> Option<Vec<([u8; 32], String)>> {
        events.iter().rev().find_map(|e| match e {
            CallEvent::Roster { members, .. } => Some(members.clone()),
            _ => None,
        })
    };
    assert_eq!(roster(&ev[1]).unwrap(), vec![(cy_fp, "Cy".to_string())]);
    assert_eq!(roster(&ev[2]).unwrap(), vec![(bea_fp, "Bea".to_string())]);

    // Bea hangs up: Cy is told she has gone.
    bea.end_call(&ada_at_bea, void_proto::call::EndReason::HungUp)
        .unwrap();
    let ev = run(&mut [&mut ada, &mut bea, &mut cy], &mut t, 30);
    assert!(ev[0].iter().any(|e| matches!(e, CallEvent::Ended { contact_fingerprint, .. } if *contact_fingerprint == bea_fp)));
    assert_eq!(roster(&ev[2]).unwrap(), vec![]);
    assert!(ada.active_call(&cy_fp).is_some());
    let _ = (ada_at_cy, cy_fp);
}

#[test]
fn a_video_call_takes_four() {
    let relay = relay();
    let clock = Arc::new(Mutex::new(1_000_000u64));
    let mut host = persisted(&relay, &clock, 51);
    let mut t = 1_000_000_000u64;
    let mut fps = Vec::new();
    let mut others = Vec::new();
    for seed in 52..57u8 {
        let mut other = persisted(&relay, &clock, seed);
        let (_, fp) = connect(&mut host, &mut other, &mut t).unwrap();
        fps.push(fp);
        others.push(other);
    }
    host.place_call(&fps[0], ONION, 1, true, t / 1000).unwrap();
    assert_eq!(host.call_room(), 2);
    host.add_to_call(&fps[1], ONION, 2, t / 1000).unwrap();
    host.add_to_call(&fps[2], ONION, 3, t / 1000).unwrap();
    assert_eq!(host.call_room(), 0);
    assert!(matches!(
        host.add_to_call(&fps[3], ONION, 4, t / 1000),
        Err(ClientError::CallFull)
    ));
}
