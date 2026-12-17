//! Registering this phone for pushes (D-052).
//!
//! An iPhone that iOS has suspended learns of a message or a call only if
//! the relay asks Apple to wake it. The platform hands the engine its push
//! tokens; the engine tells the relay which mailboxes to wake this phone
//! for — the next week of every contact's, their standby sessions', and
//! any open invitation's — and renews that as contacts and days change.
//! What this gives the relay is set out in `void_proto::push`.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use void_proto::push::{PushRegistration, REGISTER_DAYS_AHEAD};
use void_proto::queue::{epoch_of, QueueSecret};
use void_relay::protocol::{Frame, FrameType};

use super::Engine;

/// Renew at least this often, in seconds, so a relay that restarted
/// without its snapshot, or dropped the registration, learns it again.
const RENEW_SECONDS: u64 = 6 * 60 * 60;

/// After a failed registration, try again this much later.
const RETRY_SECONDS: u64 = 60;

/// This phone's push tokens and what was last registered with them.
pub(super) struct PushState {
    production: bool,
    alert_token: Vec<u8>,
    voip_token: Vec<u8>,
    /// A digest of what the registration covered: the day, the contacts,
    /// their standby sessions, the open invitations.
    registered: Option<u64>,
    /// When to renew even if nothing changed.
    renew_at: u64,
    /// Not before this (after a failure).
    next_attempt: u64,
}

impl Engine {
    /// Hand the engine this phone's push tokens. `alert_token` empty turns
    /// pushes off: the relay forgets this phone when its registration lapses.
    /// `voip_token` may be empty (calls then come as an ordinary alert).
    pub fn set_push_tokens(&mut self, alert_token: &[u8], voip_token: &[u8], production: bool) {
        if alert_token.is_empty() {
            self.push = None;
            return;
        }
        let unchanged = self.push.as_ref().is_some_and(|p| {
            p.alert_token == alert_token && p.voip_token == voip_token && p.production == production
        });
        if unchanged {
            return;
        }
        self.push = Some(PushState {
            production,
            alert_token: alert_token.to_vec(),
            voip_token: voip_token.to_vec(),
            registered: None,
            renew_at: 0,
            next_attempt: 0,
        });
    }

    /// Whether the relay has this phone's current registration.
    #[must_use]
    pub fn push_registered(&self) -> bool {
        self.push.as_ref().is_some_and(|p| p.registered.is_some())
    }

    /// Register, or renew, if anything changed or it is time. Called from
    /// [`Engine::tick`] while connected.
    pub(super) fn register_push_if_due(&mut self, now: u64) {
        let Some(push) = &self.push else { return };
        if now < push.next_attempt {
            return;
        }
        let digest = self.push_digest(now);
        if push.registered == Some(digest) && now < push.renew_at {
            return;
        }
        let (production, alert, voip) = (
            push.production,
            push.alert_token.clone(),
            push.voip_token.clone(),
        );
        let queues = self.push_queues(now);
        let frames: Vec<Frame> = PushRegistration::frames(production, &alert, &voip, &queues)
            .iter()
            .map(|r| Frame::new(FrameType::WakeRegister, r.encode()))
            .collect();
        let ok = match self.transport.exchange_batch(&frames) {
            Ok(replies) => {
                replies.len() == frames.len() && replies.iter().all(|f| f.kind == FrameType::Ack)
            }
            Err(_) => false,
        };
        if let Some(push) = &mut self.push {
            if ok {
                push.registered = Some(digest);
                push.renew_at = now + RENEW_SECONDS;
            } else {
                push.next_attempt = now + RETRY_SECONDS;
            }
        }
    }

    /// Every mailbox this phone reads in the coming week, with the keys
    /// that claim them.
    fn push_queues(&self, now: u64) -> Vec<QueueSecret> {
        let today = epoch_of(now);
        let days = today..today + REGISTER_DAYS_AHEAD;
        let mut queues = Vec::new();
        for session in self.sessions.values() {
            for epoch in days.clone() {
                queues.push(session.established.recv_queue.for_epoch(epoch));
            }
            if let Some(standby) = &session.standby {
                for epoch in days.clone() {
                    queues.push(standby.established.recv_queue.for_epoch(epoch));
                }
            }
        }
        for invite in self.pending_invites.values() {
            queues.push(invite.intro_queue.clone());
        }
        queues.sort_unstable_by_key(QueueSecret::queue_id);
        queues.dedup_by_key(|q| q.queue_id());
        queues
    }

    /// What a registration made now would cover, cheaply: renewing happens
    /// when this changes, and every [`RENEW_SECONDS`] regardless. Not a
    /// security boundary: only a change detector.
    fn push_digest(&self, now: u64) -> u64 {
        let mut h = DefaultHasher::new();
        epoch_of(now).hash(&mut h);
        for (fp, session) in &self.sessions {
            fp.hash(&mut h);
            session.established.recv_queue.queue_id().hash(&mut h);
            session
                .standby
                .as_ref()
                .map(|s| s.established.recv_queue.queue_id())
                .hash(&mut h);
        }
        for id in self.pending_invites.keys() {
            id.hash(&mut h);
        }
        h.finish()
    }
}
