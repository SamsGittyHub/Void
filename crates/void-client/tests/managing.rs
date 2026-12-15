//! Managing contacts and this phone's protections (D-047): removing and
//! blocking, the history setting, disappearing timers, the app PIN and the
//! duress PIN, and the recovery file — each end to end, through a relay.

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
use void_store::model::{Settings, TrustState};
use void_store::retention::{DisappearingTimer, RetentionPolicy};
use void_store::vault::{PinOutcome, SoftwareVault};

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

#[test]
fn a_blocked_contact_cannot_connect_again_until_unblocked() {
    let relay = relay();
    let clock = Arc::new(Mutex::new(1_000_000u64));
    let mut ada = persisted(&relay, &clock, 1);
    let mut bea = persisted(&relay, &clock, 2);
    let mut t = 1_000_000_000u64;
    let (ada_fp, bea_fp) = connect(&mut ada, &mut bea, &mut t).unwrap();
    deliver(&mut bea, &mut ada, &ada_fp, "hi Ada", &mut t);

    ada.block_contact(&bea_fp, true, t / 1000).unwrap();
    assert!(ada.contact(&bea_fp).is_none());
    assert!(ada.messages(&bea_fp).unwrap().is_empty(), "history deleted");
    assert_eq!(ada.blocked_contacts().len(), 1);
    assert_eq!(ada.blocked_contacts()[0].name, "Them");

    // Bea scans a new invitation of Ada's: Ada refuses the handshake and
    // never lists her again.
    let invite = ada
        .create_invite(b"relay.onion", "", "Again", t / 1000, 86_400)
        .unwrap();
    let fetch = bea.open_invite(&invite.link, t / 1000).unwrap();
    let mut confirmed = false;
    for _ in 0..800 {
        let _ = ada.tick(t);
        let _ = bea.tick(t);
        for e in bea.take_contact_events() {
            if matches!(e, ContactEvent::InviteReady { fetch_id, .. } if fetch_id == fetch) {
                // Bea already has a session with Ada, so she reconnects
                // deliberately.
                bea.confirm_invite_again(&fetch, "Ada", "let me in", t / 1000)
                    .unwrap();
                confirmed = true;
            }
        }
        assert!(
            !ada.take_contact_events()
                .iter()
                .any(|e| matches!(e, ContactEvent::Added { .. })),
            "a blocked contact was added"
        );
        t += PAD_INTERVAL_MS;
    }
    assert!(confirmed);
    assert!(ada.contact(&bea_fp).is_none());

    // And Ada cannot open Bea's invitation either.
    let theirs = bea
        .create_invite(b"relay.onion", "", "Ada", t / 1000, 86_400)
        .unwrap();
    let fetch = ada.open_invite(&theirs.link, t / 1000).unwrap();
    let mut refused = false;
    for _ in 0..800 {
        let _ = ada.tick(t);
        let _ = bea.tick(t);
        for e in ada.take_contact_events() {
            if matches!(e, ContactEvent::InviteReady { fetch_id, .. } if fetch_id == fetch) {
                refused =
                    ada.confirm_invite(&fetch, "Bea", "", t / 1000) == Err(ClientError::Blocked);
            }
        }
        t += PAD_INTERVAL_MS;
        if refused {
            break;
        }
    }
    assert!(refused, "connecting to a blocked person is refused");

    ada.unblock_contact(&bea_fp).unwrap();
    assert!(ada.blocked_contacts().is_empty());
    let mut ada2 = ada;
    let (_, _) = connect(&mut bea, &mut ada2, &mut t).unwrap();
    assert!(
        ada2.contact(&bea_fp).is_some(),
        "unblocked, she can connect again"
    );
}

#[test]
fn removing_a_contact_keeps_or_deletes_history_as_asked() {
    let relay = relay();
    let clock = Arc::new(Mutex::new(1_000_000u64));
    let mut ada = persisted(&relay, &clock, 3);
    let mut bea = persisted(&relay, &clock, 4);
    let mut cal = persisted(&relay, &clock, 5);
    let mut t = 1_000_000_000u64;
    let (ada_fp, bea_fp) = connect(&mut ada, &mut bea, &mut t).unwrap();
    let (ada_fp2, cal_fp) = connect(&mut ada, &mut cal, &mut t).unwrap();
    assert_eq!(ada_fp, ada_fp2);
    deliver(&mut bea, &mut ada, &ada_fp, "from bea", &mut t);
    deliver(&mut cal, &mut ada, &ada_fp, "from cal", &mut t);

    ada.remove_contact(&bea_fp, false).unwrap();
    assert!(ada.contact(&bea_fp).is_none());
    assert!(!ada.messages(&bea_fp).unwrap().is_empty(), "history kept");
    ada.remove_contact(&cal_fp, true).unwrap();
    assert!(ada.messages(&cal_fp).unwrap().is_empty(), "history deleted");
    assert_eq!(
        ada.remove_contact(&cal_fp, true),
        Err(ClientError::NoSuchContact)
    );
}

#[test]
fn a_disappearing_timer_is_set_for_both_and_applies_to_new_messages() {
    let relay = relay();
    let clock = Arc::new(Mutex::new(1_000_000u64));
    let mut ada = persisted(&relay, &clock, 6);
    let mut bea = persisted(&relay, &clock, 7);
    let mut t = 1_000_000_000u64;
    let (ada_fp, bea_fp) = connect(&mut ada, &mut bea, &mut t).unwrap();

    ada.set_disappearing_timer(&bea_fp, DisappearingTimer::OneHour, t / 1000)
        .unwrap();
    assert_eq!(
        ada.disappearing_timer(&bea_fp),
        Some(DisappearingTimer::OneHour)
    );
    run(&mut ada, &mut bea, &mut t, 300, |_, b| {
        b.disappearing_timer(&ada_fp) == Some(DisappearingTimer::OneHour)
    });
    assert!(
        bea.take_contact_events()
            .iter()
            .any(|e| matches!(e, ContactEvent::Changed { contact_fingerprint } if *contact_fingerprint == ada_fp)),
        "Bea's app is told to redraw"
    );
    // Both histories say who set it.
    assert!(ada
        .messages(&bea_fp)
        .unwrap()
        .iter()
        .any(|m| m.notice && m.body.contains("You set")));
    assert!(bea
        .messages(&ada_fp)
        .unwrap()
        .iter()
        .any(|m| m.notice && m.body.contains("1 hour")));

    deliver(&mut bea, &mut ada, &ada_fp, "gone in an hour", &mut t);
    let now = t / 1000;
    // An hour later both copies are swept.
    assert_eq!(ada.message_expiry(&bea_fp, now), now + 3600);
    assert_eq!(bea.message_expiry(&ada_fp, now), now + 3600);
    ada.run_retention_sweep(now + 3601).unwrap();
    bea.run_retention_sweep(now + 3601).unwrap();
    assert!(!ada
        .messages(&bea_fp)
        .unwrap()
        .iter()
        .any(|m| m.body == "gone in an hour"));
    assert!(!bea
        .messages(&ada_fp)
        .unwrap()
        .iter()
        .any(|m| m.body == "gone in an hour"));

    // Turning it off goes across too.
    bea.set_disappearing_timer(&ada_fp, DisappearingTimer::Off, t / 1000)
        .unwrap();
    run(&mut ada, &mut bea, &mut t, 300, |a, _| {
        a.disappearing_timer(&bea_fp) == Some(DisappearingTimer::Off)
    });
}

#[test]
fn shortening_the_history_setting_deletes_older_messages_now() {
    let relay = relay();
    let clock = Arc::new(Mutex::new(1_000_000u64));
    let mut ada = persisted(&relay, &clock, 8);
    let mut bea = persisted(&relay, &clock, 9);
    let mut t = 1_000_000_000u64;
    let (ada_fp, bea_fp) = connect(&mut ada, &mut bea, &mut t).unwrap();
    deliver(&mut bea, &mut ada, &ada_fp, "old news", &mut t);
    assert_eq!(ada.retention(), RetentionPolicy::ThirtyDays);

    // Two days later Ada shortens it to a day: the message goes at once.
    let later = t / 1000 + 2 * 86_400;
    ada.set_retention(RetentionPolicy::OneDay, later).unwrap();
    assert_eq!(ada.retention(), RetentionPolicy::OneDay);
    assert!(!ada
        .messages(&bea_fp)
        .unwrap()
        .iter()
        .any(|m| m.body == "old news"));
    assert!(ada
        .take_contact_events()
        .iter()
        .any(|e| matches!(e, ContactEvent::HistoryChanged)));
}

#[test]
fn the_pin_and_duress_pin_are_kept_as_hashes_and_survive_a_restart() {
    let relay = relay();
    let clock = Arc::new(Mutex::new(1_000_000u64));
    let mut ada = persisted(&relay, &clock, 10);
    assert!(!ada.has_pin());
    assert_eq!(ada.check_pin(b"1234").unwrap(), PinOutcome::Wrong);
    assert_eq!(
        ada.set_pin(b"1234", Some(b"1234")),
        Err(ClientError::Protocol)
    );
    ada.set_pin(b"123456", Some(b"654321")).unwrap();
    assert!(ada.has_pin() && ada.has_duress_pin());
    assert_eq!(ada.check_pin(b"123456").unwrap(), PinOutcome::Unlock);
    assert_eq!(ada.check_pin(b"654321").unwrap(), PinOutcome::Duress);
    assert_eq!(ada.check_pin(b"000000").unwrap(), PinOutcome::Wrong);
    assert!(ada.settings().duress_pin_configured);
    let stored = ada.pin_verifier_bytes().unwrap();
    assert!(
        !stored.windows(6).any(|w| w == b"123456"),
        "never the PIN itself"
    );

    ada.clear_pin().unwrap();
    assert!(!ada.has_pin() && !ada.has_duress_pin());
    assert!(!ada.settings().duress_pin_configured);
}

#[test]
fn a_pin_survives_a_restart() {
    use void_store::db::FileBackend;
    let path =
        std::env::temp_dir().join(format!("void-managing-{}-pin.voiddb", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let vault = SoftwareVault::from_raw([11u8; 32]);
    let relay = relay();
    let clock = Arc::new(Mutex::new(1_000_000u64));
    {
        let (identity, seeds) = Identity::generate_with_seeds().unwrap();
        let db = Database::create(
            FileBackend::new(&path),
            &vault,
            argon2::Params::TEST_ONLY_WEAK,
        )
        .unwrap();
        let mut e = Engine::new_persisted(
            identity,
            &seeds,
            Settings::default(),
            Box::new(MemoryTransport::new(Arc::clone(&relay), Arc::clone(&clock))),
            SecurityMode::InsecureForTesting,
            0,
            Box::new(db),
        )
        .unwrap();
        e.set_pin(b"2468", None).unwrap();
    }
    let db = Database::open(FileBackend::new(&path), &vault).unwrap();
    let e = Engine::restore(
        Box::new(db),
        Box::new(MemoryTransport::new(relay, clock)),
        SecurityMode::InsecureForTesting,
        0,
    )
    .unwrap();
    assert!(e.has_pin() && !e.has_duress_pin());
    assert_eq!(e.check_pin(b"2468").unwrap(), PinOutcome::Unlock);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn a_recovery_file_restores_the_identity_history_and_contacts_who_then_reconnect() {
    let relay = relay();
    let clock = Arc::new(Mutex::new(1_000_000u64));
    let mut ada = persisted(&relay, &clock, 12);
    let mut bea = persisted(&relay, &clock, 13);
    let mut t = 1_000_000_000u64;
    let (ada_fp, bea_fp) = connect(&mut ada, &mut bea, &mut t).unwrap();
    deliver(&mut bea, &mut ada, &ada_fp, "remember this", &mut t);
    ada.mark_verified(&bea_fp).unwrap();
    ada.rename_contact(&bea_fp, "Bea from work").unwrap();

    let archive = ada
        .export_archive(b"correct horse battery staple", true)
        .unwrap();
    assert!(
        !archive.windows(13).any(|w| w == b"remember this"),
        "sealed"
    );

    // A wrong passphrase is refused and makes nothing.
    let vault = SoftwareVault::from_raw([14u8; 32]);
    let fresh = || {
        Box::new(
            Database::create(MemoryBackend::new(), &vault, argon2::Params::TEST_ONLY_WEAK).unwrap(),
        )
    };
    assert!(matches!(
        Engine::import_archive(
            &archive,
            b"wrong",
            fresh(),
            Box::new(MemoryTransport::new(Arc::clone(&relay), Arc::clone(&clock))),
            SecurityMode::InsecureForTesting,
            t,
        ),
        Err(ClientError::BadPassphrase)
    ));

    let mut restored = Engine::import_archive(
        &archive,
        b"correct horse battery staple",
        fresh(),
        Box::new(MemoryTransport::new(Arc::clone(&relay), Arc::clone(&clock))),
        SecurityMode::InsecureForTesting,
        t,
    )
    .unwrap();
    restored.set_relay("relay.onion");
    assert_eq!(
        restored.fingerprint(),
        ada_fp,
        "same identity, same security code"
    );
    assert!(restored.contacts().is_empty(), "no sessions come back");
    assert!(restored.is_dormant(&bea_fp));
    assert!(restored
        .messages(&bea_fp)
        .unwrap()
        .iter()
        .any(|m| m.body == "remember this"));

    // Bea connects with a new invitation from the restored phone: the
    // contact comes back with the name and verification it had.
    let (_, bea_seen) = connect(&mut restored, &mut bea, &mut t).unwrap_or_else(|e| {
        // Bea already has a session with this identity; she reconnects
        // deliberately, which the apps ask her to confirm.
        panic!("reconnect failed: {e:?}")
    });
    assert_eq!(bea_seen, bea_fp);
    let contact = restored.contact(&bea_fp).expect("reconnected");
    assert_eq!(contact.local_name, "Bea from work");
    assert_eq!(contact.trust, TrustState::Verified);
    assert!(!restored.is_dormant(&bea_fp));
    deliver(&mut bea, &mut restored, &ada_fp, "welcome back", &mut t);
}
