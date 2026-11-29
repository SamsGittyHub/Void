//! Group conversations (D-035), end to end: three clients, one relay.
//!
//! Ada has Bea and Cal as contacts; Bea and Cal do not know each other. That
//! is the case groups have to get right, because it is the common one: the
//! admin forwards, so everyone hears everyone.

use std::sync::{Arc, Mutex};

use void_client::engine::{Engine, SecurityMode, TickOutcome};
use void_client::transport::MemoryTransport;
use void_client::ClientError;
use void_proto::identity::Identity;
use void_proto::record::PAD_INTERVAL_MS;
use void_relay::protocol::{Delivery, Frame, FrameType, Retrieve};
use void_relay::server::{NoPush, Relay};
use void_relay::store::Config;
use void_store::model::Settings;

fn engine(relay: Arc<Relay>, clock: Arc<Mutex<u64>>, seed: u8) -> Engine {
    let identity = Identity::from_seeds(
        &[seed; 32],
        &[seed.wrapping_mul(3).wrapping_add(7); 32],
        &[seed.wrapping_mul(5).wrapping_add(11); 32],
    );
    Engine::new(
        identity,
        Settings::default(),
        Box::new(MemoryTransport::new(relay, clock)),
        SecurityMode::InsecureForTesting,
        0,
    )
    .unwrap()
}

/// The first complete payload waiting on a queue, collected without an
/// engine: the handshake, which arrives before a session exists.
fn collect_raw(relay: &Arc<Relay>, queue: &void_proto::queue::QueueSecret) -> Option<Vec<u8>> {
    let deposit_key = queue.deposit_key();
    let queue_id = queue.queue_id();
    let mut reassembler = void_proto::record::Reassembler::new(16);
    for _ in 0..64 {
        let ch = relay
            .handle(&Frame::new(FrameType::Challenge, queue_id.to_vec()), 0)
            .ok()?;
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

/// `inviter` and `invitee` become contacts. Ticks the inviter from `t` until
/// its handshake is on the relay, and returns the time reached and both
/// fingerprints as each side knows the other: (inviter's, invitee's).
fn connect(
    relay: &Arc<Relay>,
    inviter: &mut Engine,
    invitee: &mut Engine,
    name: &str,
    mut t: u64,
) -> (u64, [u8; 32], [u8; 32]) {
    let (bundle, recv_queue) = invitee.create_bundle(b"relay.onion").unwrap();
    let invitee_fp = inviter
        .start_conversation(&bundle, name, "hello", 1_000_000)
        .unwrap();
    for _ in 0..80 {
        inviter.tick(t).unwrap();
        t += PAD_INTERVAL_MS;
        if inviter.outbox_len() == 0 {
            break;
        }
    }
    let initial = collect_raw(relay, &recv_queue).expect("the handshake should be waiting");
    let (inviter_fp, _) = invitee
        .accept_conversation(bundle.queue.queue_id, &initial, 1_000_000)
        .unwrap();
    (t, inviter_fp, invitee_fp)
}

/// One message as a test sees it: (conversation, author, text).
type Seen = ([u8; 32], Option<[u8; 32]>, String);

/// Tick every engine once per slot for `slots` slots, collecting what each
/// one received.
fn pump(engines: &mut [&mut Engine], mut t: u64, slots: u64) -> (u64, Vec<Vec<Seen>>) {
    let mut seen = vec![Vec::new(); engines.len()];
    for _ in 0..slots {
        for (i, engine) in engines.iter_mut().enumerate() {
            if let TickOutcome::Retrieved(messages) = engine.tick(t).unwrap() {
                for m in messages {
                    seen[i].push((m.contact_fingerprint, m.author, m.text));
                }
            }
        }
        t += PAD_INTERVAL_MS;
    }
    (t, seen)
}

fn texts(seen: &[Seen], group: &[u8; 32]) -> Vec<String> {
    seen.iter()
        .filter(|(c, a, _)| c == group && a.is_some())
        .map(|(_, _, t)| t.clone())
        .collect()
}

#[test]
fn a_group_reaches_members_who_are_not_each_others_contacts() {
    let relay = Arc::new(Relay::new(Config::default(), Box::new(NoPush)));
    let clock = Arc::new(Mutex::new(0u64));
    let mut ada = engine(relay.clone(), clock.clone(), 1);
    let mut bea = engine(relay.clone(), clock.clone(), 2);
    let mut cal = engine(relay.clone(), clock.clone(), 3);

    let (t, ada_fp, bea_fp) = connect(&relay, &mut ada, &mut bea, "Bea", 0);
    let (t, _, cal_fp) = connect(&relay, &mut ada, &mut cal, "Cal", t);
    assert!(bea.contact(&cal_fp).is_none(), "Bea and Cal are strangers");

    let group = ada
        .create_group("Trip", &[bea_fp, cal_fp], 1_000_000)
        .unwrap();
    assert!(ada.is_group(&group));
    let (t, seen) = pump(&mut [&mut ada, &mut bea, &mut cal], t, 300);
    // Both were told they were added, under the group's id.
    assert!(seen[1].iter().any(|(c, a, _)| c == &group && a.is_none()));
    assert!(seen[2].iter().any(|(c, a, _)| c == &group && a.is_none()));
    let at_bea = bea.group(&group).expect("Bea learned the group");
    assert_eq!(at_bea.name, "Trip");
    assert_eq!(at_bea.admin, ada_fp);
    assert_eq!(at_bea.members.len(), 3);

    // Bea writes. Ada hears it directly; Cal only through Ada.
    bea.send(&group, "who's driving?", 1_000_010).unwrap();
    let (t, seen) = pump(&mut [&mut ada, &mut bea, &mut cal], t, 400);
    assert_eq!(texts(&seen[0], &group), vec!["who's driving?"]);
    assert_eq!(
        texts(&seen[2], &group),
        vec!["who's driving?"],
        "forwarded once"
    );
    let from = seen[2].iter().find(|(_, a, _)| a.is_some()).unwrap().1;
    assert_eq!(from, Some(bea_fp), "credited to Bea, not to Ada");
    assert!(
        texts(&seen[1], &group).is_empty(),
        "nobody echoes Bea to herself"
    );

    // Cal answers; Bea hears it through Ada.
    cal.send(&group, "me", 1_000_020).unwrap();
    let (t, seen) = pump(&mut [&mut ada, &mut bea, &mut cal], t, 400);
    assert_eq!(texts(&seen[1], &group), vec!["me"]);
    assert_eq!(texts(&seen[0], &group), vec!["me"]);

    // Ada writes to everyone directly.
    ada.send(&group, "leaving at 9", 1_000_030).unwrap();
    let (t, seen) = pump(&mut [&mut ada, &mut bea, &mut cal], t, 400);
    assert_eq!(texts(&seen[1], &group), vec!["leaving at 9"]);
    assert_eq!(texts(&seen[2], &group), vec!["leaving at 9"]);

    // Ada removes Cal. Cal is told, and can no longer send.
    ada.set_group_members(&group, &[bea_fp], 1_000_040).unwrap();
    let (t, _) = pump(&mut [&mut ada, &mut bea, &mut cal], t, 300);
    assert!(!cal.group(&group).unwrap().active);
    assert_eq!(bea.group(&group).unwrap().members.len(), 2);
    assert!(matches!(
        cal.send(&group, "still here?", 1_000_050),
        Err(ClientError::NotInGroup)
    ));

    // Bea leaves. Ada drops her.
    bea.leave_group(&group, 1_000_060).unwrap();
    let (_, _) = pump(&mut [&mut ada, &mut bea, &mut cal], t, 300);
    assert!(!ada.group(&group).unwrap().has_member(&bea_fp));
    assert!(!bea.group(&group).unwrap().active);
}

#[test]
fn only_the_admin_changes_a_group_or_speaks_for_someone_else() {
    let relay = Arc::new(Relay::new(Config::default(), Box::new(NoPush)));
    let clock = Arc::new(Mutex::new(0u64));
    let mut ada = engine(relay.clone(), clock.clone(), 1);
    let mut bea = engine(relay.clone(), clock.clone(), 2);

    let (t, _, bea_fp) = connect(&relay, &mut ada, &mut bea, "Bea", 0);
    let group = ada.create_group("Two", &[bea_fp], 1_000_000).unwrap();
    let (_, _) = pump(&mut [&mut ada, &mut bea], t, 300);

    // Bea is a member, not the admin.
    assert!(matches!(
        bea.rename_group(&group, "Mine now", 1_000_010),
        Err(ClientError::NotInGroup)
    ));
    assert!(matches!(
        bea.set_group_members(&group, &[], 1_000_010),
        Err(ClientError::NotInGroup)
    ));
    // Nobody can be put in a group who is not a contact.
    assert!(matches!(
        ada.create_group("x", &[[9u8; 32]], 1_000_010),
        Err(ClientError::NoSuchContact)
    ));
}
