//! Restart-survival integration tests (FR-STOR-01).
//!
//! `void-store` was complete and tested for a long time before anything
//! called it from the engine — these tests are the proof that the wiring in
//! `Engine::new_persisted` / `Engine::restore` actually closes that gap: a
//! conversation must survive the process ending, not just a struct method
//! returning the right bytes in isolation.
//!
//! A real `FileBackend` is used rather than the in-memory one, so "the
//! process ends and a new one starts" is not a metaphor: the first `Engine`
//! and its `Database` are fully dropped, and the second is built from nothing
//! but the path on disk.

use std::sync::{Arc, Mutex};

use void_client::engine::{ContactEvent, Engine, SecurityMode, TickOutcome};
use void_client::transport::MemoryTransport;
use void_crypto::argon2;
use void_proto::identity::Identity;
use void_proto::record::PAD_INTERVAL_MS;
use void_relay::server::{NoPush, Relay};
use void_relay::store::Config;
use void_store::db::{Database, FileBackend};
use void_store::model::{DeliveryState, Settings, TrustState};
use void_store::vault::SoftwareVault;

fn relay() -> Arc<Relay> {
    Arc::new(Relay::new(Config::default(), Box::new(NoPush)))
}

fn bob(relay: Arc<Relay>, clock: Arc<Mutex<u64>>) -> Engine {
    let identity = Identity::from_seeds(&[2u8; 32], &[13u8; 32], &[17u8; 32]);
    Engine::new(
        identity,
        Settings::default(),
        Box::new(MemoryTransport::new(relay, clock)),
        SecurityMode::InsecureForTesting,
        0,
    )
    .unwrap()
}

/// A fresh path in the system temp directory, unique to this test process and
/// this call, so parallel test runs never collide.
fn temp_db_path(label: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "void-persistence-test-{}-{label}.voiddb",
        std::process::id()
    ))
}

fn drain(engine: &mut Engine, start_ms: u64, slots: u64) -> u64 {
    let mut t = start_ms;
    for _ in 0..slots {
        let _ = engine.tick(t);
        t += PAD_INTERVAL_MS;
        if engine.outbox_len() == 0 {
            break;
        }
    }
    t
}

fn pump(engine: &mut Engine, start_ms: u64, slots: u64) -> (u64, Vec<String>) {
    let mut t = start_ms;
    let mut received = Vec::new();
    for _ in 0..slots {
        if let Ok(TickOutcome::Retrieved(msgs)) = engine.tick(t) {
            received.extend(msgs.into_iter().map(|m| m.text));
        }
        t += PAD_INTERVAL_MS;
    }
    (t, received)
}

fn collect_raw(relay: &Arc<Relay>, queue: &void_proto::queue::QueueSecret) -> Option<Vec<u8>> {
    use void_relay::protocol::{Delivery, Frame, FrameType, Retrieve};
    let deposit_key = queue.deposit_key();
    let queue_id = queue.queue_id();
    let mut reassembler = void_proto::record::Reassembler::new(16);
    for _ in 0..64 {
        let ch = relay
            .handle(&Frame::new(FrameType::Challenge, queue_id.to_vec()), 0)
            .ok()?;
        if ch.kind != FrameType::ChallengeReply {
            return None;
        }
        let mut challenge = [0u8; 32];
        challenge.copy_from_slice(&ch.body);
        let resp = relay
            .handle(
                &Frame::new(
                    FrameType::Retrieve,
                    Retrieve {
                        queue_id,
                        challenge,
                        retrieval_public: queue.retrieval_public(),
                        proof: queue.prove_retrieval(&challenge),
                    }
                    .encode(),
                ),
                0,
            )
            .ok()?;
        if resp.kind != FrameType::Delivery {
            return None;
        }
        let d = Delivery::decode(&resp.body).ok()?;
        if d.sealed.is_empty() {
            return None;
        }
        let record = void_proto::envelope::open(
            &deposit_key,
            &void_proto::envelope::Deposit {
                queue_id,
                sealed: d.sealed,
            },
        )
        .ok()?;
        if let Ok(Some(payload)) = reassembler.push(&record) {
            return Some(payload);
        }
    }
    None
}

#[test]
fn a_restarted_engine_recovers_its_conversation_and_keeps_talking() {
    let path = temp_db_path("recovers-and-keeps-talking");
    let vault = SoftwareVault::from_raw([9u8; 32]);
    let relay = relay();
    let clock = Arc::new(Mutex::new(1_000_000u64));

    let db = Database::create(
        FileBackend::new(&path),
        &vault,
        argon2::Params::TEST_ONLY_WEAK,
    )
    .unwrap();
    let (identity, seeds) = Identity::generate_with_seeds().unwrap();
    let mut alice = Engine::new_persisted(
        identity,
        &seeds,
        Settings::default(),
        Box::new(MemoryTransport::new(Arc::clone(&relay), Arc::clone(&clock))),
        SecurityMode::InsecureForTesting,
        0,
        Box::new(db),
    )
    .unwrap();
    let mut bob_engine = bob(Arc::clone(&relay), Arc::clone(&clock));

    let (bundle, bob_queue) = bob_engine.create_bundle(b"relay.onion").unwrap();
    let bob_fp = alice
        .start_conversation(&bundle, "Bob", "hello from before the restart", 1_000_000)
        .unwrap();
    let t = drain(&mut alice, 0, 40);
    assert_eq!(
        alice.outbox_len(),
        0,
        "the handshake must have been deposited"
    );

    let initial = collect_raw(&relay, &bob_queue).expect("bob should find the handshake");
    let (alice_fp, first) = bob_engine
        .accept_conversation(bundle.queue.queue_id, &initial, 1_000_000)
        .unwrap();
    assert_eq!(first, "hello from before the restart");

    // One full round trip before the restart, crossing a ratchet step in
    // each direction.
    bob_engine
        .send(&alice_fp, "reply before restart", 1_000_100)
        .unwrap();
    let t2 = drain(&mut bob_engine, t, 40);
    let (t3, got) = pump(&mut alice, t2, 40);
    assert!(got.contains(&"reply before restart".to_string()));

    let alice_public = alice.identity_public().clone();
    let alice_fingerprint = alice.fingerprint();

    // The process ends. Everything `alice`'s `Engine` held in RAM — the
    // ratchet, the contact, the queues, the identity — is gone.
    drop(alice);

    // A new process starts, pointed at nothing but the same file.
    let db2 = Database::open(FileBackend::new(&path), &vault).unwrap();
    let mut alice2 = Engine::restore(
        Box::new(db2),
        Box::new(MemoryTransport::new(Arc::clone(&relay), Arc::clone(&clock))),
        SecurityMode::InsecureForTesting,
        t3,
    )
    .unwrap();

    // Same identity: the peer must not see this as a key change.
    assert_eq!(alice2.identity_public(), &alice_public);
    assert_eq!(alice2.fingerprint(), alice_fingerprint);

    // The contact and its trust state survived.
    let contact = alice2
        .contact(&bob_fp)
        .expect("bob's contact must survive a restart");
    assert_eq!(contact.local_name, "Bob");
    assert_eq!(contact.trust, TrustState::Unverified);

    // The conversation continues with no renegotiation: Bob sends, the
    // restored engine receives, and the restored engine can reply.
    bob_engine
        .send(&alice_fp, "does alice still hear me", 1_000_200)
        .unwrap();
    let t4 = drain(&mut bob_engine, t3, 40);
    let (t5, got2) = pump(&mut alice2, t4, 40);
    assert!(
        got2.contains(&"does alice still hear me".to_string()),
        "the restored engine must still be able to receive: got {got2:?}"
    );

    alice2
        .send(&bob_fp, "yes, still here after the restart", 1_000_300)
        .unwrap();
    let t6 = drain(&mut alice2, t5, 40);
    let (_, got3) = pump(&mut bob_engine, t6, 40);
    assert!(
        got3.contains(&"yes, still here after the restart".to_string()),
        "the restored engine must still be able to send: got {got3:?}"
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn message_history_and_delivery_state_survive_a_restart() {
    let path = temp_db_path("history-survives");
    let vault = SoftwareVault::from_raw([11u8; 32]);
    let relay = relay();
    let clock = Arc::new(Mutex::new(2_000_000u64));

    let db = Database::create(
        FileBackend::new(&path),
        &vault,
        argon2::Params::TEST_ONLY_WEAK,
    )
    .unwrap();
    let (identity, seeds) = Identity::generate_with_seeds().unwrap();
    let mut alice = Engine::new_persisted(
        identity,
        &seeds,
        Settings::default(),
        Box::new(MemoryTransport::new(Arc::clone(&relay), Arc::clone(&clock))),
        SecurityMode::InsecureForTesting,
        0,
        Box::new(db),
    )
    .unwrap();
    let mut bob_engine = bob(Arc::clone(&relay), Arc::clone(&clock));

    let (bundle, bob_queue) = bob_engine.create_bundle(b"relay.onion").unwrap();
    alice
        .start_conversation(&bundle, "Bob", "message one", 2_000_000)
        .unwrap();
    let t = drain(&mut alice, 0, 40);
    // The handshake's own fragment is gone from the outbox and its message
    // record's delivery state moved to `Deposited` — proving the deposit
    // bookkeeping (`on_outbox_item_deposited`) reached the store, not just
    // the in-memory outbox.
    assert_eq!(alice.outbox_len(), 0);

    let initial = collect_raw(&relay, &bob_queue).expect("bob should find the handshake");
    bob_engine
        .accept_conversation(bundle.queue.queue_id, &initial, 2_000_000)
        .unwrap();

    drop(alice);

    let db2 = Database::open(FileBackend::new(&path), &vault).unwrap();
    let engine2 = Engine::restore(
        Box::new(db2),
        Box::new(MemoryTransport::new(Arc::clone(&relay), Arc::clone(&clock))),
        SecurityMode::InsecureForTesting,
        t,
    )
    .unwrap();

    // Re-open the raw store directly to inspect what actually persisted,
    // independent of whatever in-memory view the engine exposes.
    drop(engine2);
    let db3 = Database::open(FileBackend::new(&path), &vault).unwrap();
    let messages = db3.list(void_store::db::Kind::Message).unwrap();
    assert_eq!(
        messages.len(),
        1,
        "the first message must be stored exactly once"
    );
    let stored = void_store::model::StoredMessage::decode(&messages[0].payload).unwrap();
    assert_eq!(stored.body, "message one");
    assert_eq!(
        stored.delivery,
        DeliveryState::Deposited,
        "delivery state must have advanced past Queued once the handshake left the outbox"
    );

    let _ = std::fs::remove_file(&path);
}

/// A persisted engine for Bob, created fresh at `path`.
fn persisted_bob(
    path: &std::path::Path,
    vault: &SoftwareVault,
    relay: &Arc<Relay>,
    clock: &Arc<Mutex<u64>>,
) -> Engine {
    let db = Database::create(
        FileBackend::new(path),
        vault,
        argon2::Params::TEST_ONLY_WEAK,
    )
    .unwrap();
    let (identity, seeds) = Identity::generate_with_seeds().unwrap();
    Engine::new_persisted(
        identity,
        &seeds,
        Settings::default(),
        Box::new(MemoryTransport::new(Arc::clone(relay), Arc::clone(clock))),
        SecurityMode::InsecureForTesting,
        0,
        Box::new(db),
    )
    .unwrap()
}

/// Bob's engine again, rebuilt from nothing but the file.
fn restored(
    path: &std::path::Path,
    vault: &SoftwareVault,
    relay: &Arc<Relay>,
    clock: &Arc<Mutex<u64>>,
    now_ms: u64,
) -> Engine {
    let db = Database::open(FileBackend::new(path), vault).unwrap();
    Engine::restore(
        Box::new(db),
        Box::new(MemoryTransport::new(Arc::clone(relay), Arc::clone(clock))),
        SecurityMode::InsecureForTesting,
        now_ms,
    )
    .unwrap()
}

/// Tick `inviter` and `invitee` in turn until the inviter reports a contact.
fn until_added(inviter: &mut Engine, invitee: &mut Engine, start_ms: u64) -> Option<[u8; 32]> {
    let mut t = start_ms;
    for _ in 0..400 {
        let _ = invitee.tick(t);
        let _ = inviter.tick(t);
        for event in inviter.take_contact_events() {
            if let ContactEvent::Added {
                contact_fingerprint,
                ..
            } = event
            {
                return Some(contact_fingerprint);
            }
        }
        t += PAD_INTERVAL_MS;
    }
    None
}

#[test]
fn a_pending_invite_survives_a_restart() {
    // The person an invitation was sent to may accept it hours later, long
    // after the app that made it was killed. The prekey secrets have to be on
    // disk, or the handshake arrives to an inviter who can no longer answer.
    let path = temp_db_path("invite-survives");
    let vault = SoftwareVault::from_raw([21u8; 32]);
    let relay = relay();
    let clock = Arc::new(Mutex::new(1_000_000u64));

    let mut bob_engine = persisted_bob(&path, &vault, &relay, &clock);
    let invite = bob_engine
        .create_invite(b"relay.onion", "Bob", "Alice", 1_000, 86_400)
        .unwrap();
    // Killed before it had parked a single record of the invitation.
    drop(bob_engine);

    let mut bob_engine = restored(&path, &vault, &relay, &clock, 0);
    assert!(bob_engine.has_pending_invite(&invite.id));
    assert_eq!(
        bob_engine.invite_link(&invite.id),
        Some(invite.link.as_str())
    );
    assert!(
        bob_engine.invite_upload_remaining(&invite.id).unwrap() > 0,
        "the unfinished upload survives with the invitation"
    );

    let mut alice = bob_like_alice(&relay, &clock);
    let fetch = alice.open_invite(&invite.link, 0).unwrap();
    let mut t = 0u64;
    let mut confirmed = false;
    for _ in 0..200 {
        let _ = bob_engine.tick(t);
        let _ = alice.tick(t);
        if alice
            .take_contact_events()
            .iter()
            .any(|e| matches!(e, ContactEvent::InviteReady { .. }))
        {
            alice
                .confirm_invite(&fetch, "", "sent after bob restarted", t / 1000)
                .unwrap();
            confirmed = true;
            break;
        }
        t += PAD_INTERVAL_MS;
    }
    assert!(
        confirmed,
        "the restored engine must finish parking the invitation"
    );
    let added = until_added(&mut bob_engine, &mut alice, t);
    assert_eq!(added, Some(alice.fingerprint()));
    assert_eq!(
        bob_engine.contact(&alice.fingerprint()).unwrap().local_name,
        "Alice",
        "the invitation's contact label survives the restart too"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn a_handshake_half_received_before_a_restart_still_completes() {
    // The relay deletes each record as it hands it over. A handshake spans
    // about thirteen records uploaded one per slot, so an inviter that
    // collects mid-upload and is then killed held the only copy of what it
    // had collected — in RAM. It has to be on disk.
    let path = temp_db_path("half-handshake");
    let vault = SoftwareVault::from_raw([22u8; 32]);
    let relay = relay();
    let clock = Arc::new(Mutex::new(1_000_000u64));

    let mut bob_engine = persisted_bob(&path, &vault, &relay, &clock);
    let (bundle, intro) = bob_engine.create_bundle(b"relay.onion").unwrap();
    let mut alice = bob_like_alice(&relay, &clock);
    alice
        .start_conversation(&bundle, "Bob", "split across a restart", 1_000)
        .unwrap();
    let total = alice.outbox_len();
    assert!(total > 4);

    // Alice uploads about half of the handshake.
    let mut t = 0u64;
    while alice.outbox_len() > total / 2 {
        alice.tick(t).unwrap();
        t += PAD_INTERVAL_MS;
    }
    assert!(relay.metrics().unwrap().records > 0);

    // Bob collects what is there — and so empties the relay of it.
    let mut collected = false;
    for _ in 0..20 {
        if let TickOutcome::Retrieved(_) = bob_engine.tick(t).unwrap() {
            collected = true;
            break;
        }
        t += PAD_INTERVAL_MS;
    }
    assert!(collected);
    // Bob's own cover deposits are on the relay too (D-048); what matters is
    // that his intro queue is empty.
    assert!(
        collect_raw(&relay, &intro).is_none(),
        "the relay no longer holds the half bob collected"
    );
    assert!(bob_engine.take_contact_events().is_empty());

    // Bob's process dies with half a handshake. A new one starts from disk.
    drop(bob_engine);
    let mut bob_engine = restored(&path, &vault, &relay, &clock, t);

    // Alice uploads the rest; the restored Bob must finish the handshake.
    let added = until_added(&mut bob_engine, &mut alice, t);
    assert_eq!(
        added,
        Some(alice.fingerprint()),
        "the restored engine must complete the handshake from the fragments it kept"
    );
    let history = bob_engine.messages(&alice.fingerprint()).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].body, "split across a restart");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn a_message_queued_before_a_restart_is_marked_sent_after_it() {
    // The outbox survives a restart; so must the link from each queued
    // fragment back to the stored message it carries, or the history shows
    // "Waiting to send" forever for a message that went out.
    let path = temp_db_path("queued-then-sent");
    let vault = SoftwareVault::from_raw([23u8; 32]);
    let relay = relay();
    let clock = Arc::new(Mutex::new(1_000_000u64));

    let mut alice = persisted_bob(&path, &vault, &relay, &clock);
    let mut bob_engine = bob(Arc::clone(&relay), Arc::clone(&clock));
    let (bundle, bob_queue) = bob_engine.create_bundle(b"relay.onion").unwrap();
    let bob_fp = alice
        .start_conversation(&bundle, "Bob", "hello", 1_000)
        .unwrap();
    let t = drain(&mut alice, 0, 40);
    let initial = collect_raw(&relay, &bob_queue).unwrap();
    bob_engine
        .accept_conversation(bundle.queue.queue_id, &initial, 1_000)
        .unwrap();

    // Offline: the message queues, and is stored as waiting to send.
    alice
        .set_transport(Box::new(void_client::transport::NullTransport::new()))
        .unwrap();
    alice.send(&bob_fp, "sent while offline", 1_100).unwrap();
    assert!(alice.outbox_len() > 0);
    drop(alice);

    let mut alice = restored(&path, &vault, &relay, &clock, t);
    let queued = alice.messages(&bob_fp).unwrap();
    assert_eq!(queued.last().unwrap().body, "sent while offline");
    assert_eq!(queued.last().unwrap().delivery, DeliveryState::Queued);

    drain(&mut alice, t, 60);
    assert_eq!(alice.outbox_len(), 0);
    let history = alice.messages(&bob_fp).unwrap();
    assert_eq!(
        history.last().unwrap().delivery,
        DeliveryState::Deposited,
        "a message that left the outbox after a restart must read as sent"
    );
    let _ = std::fs::remove_file(&path);
}

/// An unpersisted engine standing in for the other person.
fn bob_like_alice(relay: &Arc<Relay>, clock: &Arc<Mutex<u64>>) -> Engine {
    let identity = Identity::from_seeds(&[31u8; 32], &[32u8; 32], &[33u8; 32]);
    Engine::new(
        identity,
        Settings::default(),
        Box::new(MemoryTransport::new(Arc::clone(relay), Arc::clone(clock))),
        SecurityMode::InsecureForTesting,
        0,
    )
    .unwrap()
}

#[test]
fn a_renamed_contact_keeps_its_name_after_a_restart() {
    let path = temp_db_path("rename-persists");
    let vault = SoftwareVault::from_raw([24u8; 32]);
    let relay = relay();
    let clock = Arc::new(Mutex::new(1_000_000u64));

    let mut alice = persisted_bob(&path, &vault, &relay, &clock);
    let mut bob_engine = bob(Arc::clone(&relay), Arc::clone(&clock));
    let (bundle, _) = bob_engine.create_bundle(b"relay.onion").unwrap();
    let bob_fp = alice.start_conversation(&bundle, "", "", 1_000).unwrap();
    alice
        .rename_contact(&bob_fp, "  Bob from the café  ")
        .unwrap();
    alice.set_invite_name("Alice");
    drop(alice);

    let alice = restored(&path, &vault, &relay, &clock, 0);
    assert_eq!(
        alice.contact(&bob_fp).unwrap().local_name,
        "Bob from the café",
        "a rename is stored, trimmed, and survives a restart"
    );
    assert_eq!(alice.settings().invite_name, "Alice");
    assert!(
        alice.messages(&bob_fp).unwrap().is_empty(),
        "connecting without a first message stores nothing to show"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn an_attachment_and_its_key_survive_a_restart_at_both_ends() {
    // D-032: the key that opens a file's sealed copy lives in the encrypted
    // database with its message, so a restart loses neither — and destroying
    // the database is destroying the file.
    use void_proto::attachment::{Attachment, AttachmentSecrets};
    use void_store::model::Direction;

    let alice_path = temp_db_path("attachment-alice");
    let bob_path = temp_db_path("attachment-bob");
    let vault = SoftwareVault::from_raw([4u8; 32]);
    let relay = relay();
    let clock = Arc::new(Mutex::new(1_000_000u64));
    let mut alice = persisted_bob(&alice_path, &vault, &relay, &clock);
    let mut bob = persisted_bob(&bob_path, &vault, &relay, &clock);

    let (bundle, bob_queue) = bob.create_bundle(b"relay.onion").unwrap();
    let bob_fp = alice
        .start_conversation(&bundle, "Bob", "hi", 1_000_000)
        .unwrap();
    let t = drain(&mut alice, 0, 40);
    let initial = collect_raw(&relay, &bob_queue).unwrap();
    let (alice_fp, _) = bob
        .accept_conversation(bundle.queue.queue_id, &initial, 1_000_000)
        .unwrap();

    let secrets = AttachmentSecrets::generate().unwrap();
    let attachment = Attachment::new(
        &secrets,
        9_000,
        "notes.txt",
        "text/plain",
        0,
        0,
        "the notes",
    )
    .unwrap();
    let blob = attachment.blob_id();
    alice
        .send_attachment(&bob_fp, attachment.clone(), 1_000_100)
        .unwrap();
    let t = drain(&mut alice, t, 40);
    let (t, got) = pump(&mut bob, t, 40);
    assert!(got.contains(&"the notes".to_string()));

    drop(alice);
    drop(bob);
    let alice = restored(&alice_path, &vault, &relay, &clock, t);
    let bob = restored(&bob_path, &vault, &relay, &clock, t);

    let (theirs, peer, direction) = bob.attachment(&blob).expect("bob still has it");
    assert_eq!(theirs, attachment);
    assert_eq!((peer, direction), (alice_fp, Direction::Incoming));
    let (ours, peer, direction) = alice.attachment(&blob).expect("alice still has it");
    assert_eq!(ours, attachment);
    assert_eq!((peer, direction), (bob_fp, Direction::Outgoing));
    assert_eq!(bob.attachment_ids(), vec![blob]);

    // History shows it with its caption, and ids are stable across reads.
    let history = bob.messages_with_ids(&alice_fp).unwrap();
    let (id, message) = history
        .iter()
        .find(|(_, m)| m.attachment.is_some())
        .unwrap();
    assert_eq!(message.body, "the notes");
    let again = bob.messages_with_ids(&alice_fp).unwrap();
    assert!(again.iter().any(|(i, _)| i == id));

    let _ = std::fs::remove_file(&alice_path);
    let _ = std::fs::remove_file(&bob_path);
}

#[test]
fn a_profile_picture_reaches_a_contact_and_survives_a_restart_at_both_ends() {
    use void_proto::attachment::{Attachment, AttachmentSecrets};
    let alice_path = temp_db_path("profile-alice");
    let bob_path = temp_db_path("profile-bob");
    let vault = SoftwareVault::from_raw([5u8; 32]);
    let relay = relay();
    let clock = Arc::new(Mutex::new(1_000_000u64));
    let mut alice = persisted_bob(&alice_path, &vault, &relay, &clock);
    let mut bob = persisted_bob(&bob_path, &vault, &relay, &clock);

    let (bundle, bob_queue) = bob.create_bundle(b"relay.onion").unwrap();
    let bob_fp = alice
        .start_conversation(&bundle, "Bob", "hi", 1_000_000)
        .unwrap();
    let t = drain(&mut alice, 0, 40);
    let initial = collect_raw(&relay, &bob_queue).unwrap();
    let (alice_fp, _) = bob
        .accept_conversation(bundle.queue.queue_id, &initial, 1_000_000)
        .unwrap();

    let secrets = AttachmentSecrets::generate().unwrap();
    let picture =
        Attachment::new(&secrets, 30_000, "profile.jpg", "image/jpeg", 512, 512, "").unwrap();
    let blob = picture.blob_id();
    alice
        .set_profile_picture(Some(picture.clone()), 1_000_100)
        .unwrap();
    alice.send(&bob_fp, "new picture", 1_000_101).unwrap();
    let t = drain(&mut alice, t, 40);
    let (t, got) = pump(&mut bob, t, 40);
    assert_eq!(
        got,
        vec!["new picture".to_string()],
        "the picture is not a message"
    );
    assert_eq!(bob.take_profile_changes(), vec![alice_fp]);
    assert!(bob.take_profile_changes().is_empty());
    assert_eq!(bob.profile_pictures(), vec![(alice_fp, picture.clone())]);
    assert_eq!(bob.profile_attachment(&blob), Some(picture.clone()));
    assert!(bob
        .messages_with_ids(&alice_fp)
        .unwrap()
        .iter()
        .all(|(_, m)| m.attachment.is_none()));

    drop(alice);
    drop(bob);
    let mut alice = restored(&alice_path, &vault, &relay, &clock, t);
    let mut bob = restored(&bob_path, &vault, &relay, &clock, t);
    assert_eq!(
        alice.profile_pictures(),
        vec![(alice.fingerprint(), picture.clone())]
    );
    assert_eq!(bob.profile_pictures(), vec![(alice_fp, picture.clone())]);
    assert_eq!(
        bob.attachment_ids(),
        vec![blob],
        "the sweep keeps its sealed copy"
    );

    // Removing it reaches them too.
    alice.set_profile_picture(None, t / 1000 + 10).unwrap();
    let t = drain(&mut alice, t, 40);
    let _ = pump(&mut bob, t, 40);
    assert_eq!(bob.take_profile_changes(), vec![alice_fp]);
    assert!(bob.profile_pictures().is_empty());
    assert!(alice.profile_pictures().is_empty());

    let _ = std::fs::remove_file(&alice_path);
    let _ = std::fs::remove_file(&bob_path);
}

#[test]
fn a_group_and_its_history_survive_a_restart() {
    let path = temp_db_path("group-persists");
    let vault = SoftwareVault::from_raw([25u8; 32]);
    let relay = relay();
    let clock = Arc::new(Mutex::new(1_000_000u64));

    let mut alice = persisted_bob(&path, &vault, &relay, &clock);
    let mut bob_engine = bob(Arc::clone(&relay), Arc::clone(&clock));
    let (bundle, _) = bob_engine.create_bundle(b"relay.onion").unwrap();
    let bob_fp = alice.start_conversation(&bundle, "Bob", "", 1_000).unwrap();
    let group = alice.create_group("Book club", &[bob_fp], 1_000).unwrap();
    alice.send(&group, "chapter 3 by Friday", 1_001).unwrap();
    drop(alice);

    let alice = restored(&path, &vault, &relay, &clock, 0);
    let g = alice.group(&group).expect("the group survives");
    assert_eq!(g.name, "Book club");
    assert!(g.active && g.has_member(&bob_fp));
    assert_eq!(g.admin, alice.fingerprint());
    let history = alice.messages(&group).unwrap();
    assert!(
        history.iter().any(|m| m.notice),
        "the notice that it was made"
    );
    let post = history
        .iter()
        .find(|m| m.body == "chapter 3 by Friday")
        .expect("the post is in the group's history");
    assert_eq!(post.group_post.unwrap().author, alice.fingerprint());
    assert!(
        alice.messages(&bob_fp).unwrap().is_empty(),
        "a group post is not in the one-to-one history"
    );
    let _ = std::fs::remove_file(&path);
}
