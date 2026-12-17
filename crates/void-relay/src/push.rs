//! Which phones to wake for which mailboxes (D-052).
//!
//! The relay's one piece of linkage, kept here so review can see all of it:
//! a phone's push tokens, and the mailboxes it asked to be woken for. Nothing
//! else — no identity, no contact, no history of pushes sent. A registration
//! lapses after [`REGISTRATION_TTL_SECONDS`] unless the phone renews it, and
//! a token Apple says is gone is forgotten at once.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use void_proto::push::{PushRegistration, MAX_TOKEN_LEN, REGISTRATION_TTL_SECONDS};
use void_proto::queue::QueueId;
use void_proto::wire::{Reader, Writer};

use crate::{RelayError, RelayResult};

/// The most phones one relay keeps registrations for.
pub const MAX_TARGETS: usize = 100_000;

/// The most mailboxes one phone may register.
pub const MAX_QUEUES_PER_TARGET: usize = 2_048;

/// A phone to wake.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PushTarget {
    /// Apple's production service, or its sandbox.
    pub production: bool,
    /// Token for "New message" pushes.
    pub alert_token: Vec<u8>,
    /// Token for VoIP pushes that ring; may be empty.
    pub voip_token: Vec<u8>,
}

struct Entry {
    target: Arc<PushTarget>,
    queues: BTreeSet<QueueId>,
    expires_at: u64,
}

/// Registrations, by alert token, and the mailbox index over them.
#[derive(Default)]
pub struct PushRegistry {
    by_token: BTreeMap<Vec<u8>, Entry>,
    by_queue: BTreeMap<QueueId, Vec<u8>>,
}

impl PushRegistry {
    /// Apply one registration frame.
    pub fn register(&mut self, reg: &PushRegistration, now: u64) -> RelayResult<()> {
        if !self.by_token.contains_key(&reg.alert_token) && self.by_token.len() >= MAX_TARGETS {
            return Err(RelayError::Refused);
        }
        if reg.replace {
            self.forget(&reg.alert_token);
        }
        let target = Arc::new(PushTarget {
            production: reg.production,
            alert_token: reg.alert_token.clone(),
            voip_token: reg.voip_token.clone(),
        });
        let mut queues = self
            .by_token
            .remove(&reg.alert_token)
            .map(|e| e.queues)
            .unwrap_or_default();
        for q in &reg.queues {
            if queues.len() >= MAX_QUEUES_PER_TARGET {
                break;
            }
            // A mailbox belongs to one phone: a later claim wins.
            if let Some(old) = self.by_queue.insert(*q, reg.alert_token.clone()) {
                if old != reg.alert_token {
                    if let Some(e) = self.by_token.get_mut(&old) {
                        e.queues.remove(q);
                    }
                }
            }
            queues.insert(*q);
        }
        self.by_token.insert(
            reg.alert_token.clone(),
            Entry {
                target,
                queues,
                expires_at: now + REGISTRATION_TTL_SECONDS,
            },
        );
        Ok(())
    }

    /// The phone to wake for a deposit into `queue`, if any.
    #[must_use]
    pub fn target_for(&self, queue: &QueueId, now: u64) -> Option<Arc<PushTarget>> {
        let token = self.by_queue.get(queue)?;
        let entry = self.by_token.get(token)?;
        (entry.expires_at > now).then(|| Arc::clone(&entry.target))
    }

    /// Forget a phone: every mailbox it registered.
    pub fn forget(&mut self, alert_token: &[u8]) {
        if let Some(entry) = self.by_token.remove(alert_token) {
            for q in entry.queues {
                if self.by_queue.get(&q).is_some_and(|t| t == alert_token) {
                    self.by_queue.remove(&q);
                }
            }
        }
    }

    /// Drop lapsed registrations. Returns how many phones went.
    pub fn sweep(&mut self, now: u64) -> usize {
        let lapsed: Vec<Vec<u8>> = self
            .by_token
            .iter()
            .filter(|(_, e)| e.expires_at <= now)
            .map(|(t, _)| t.clone())
            .collect();
        for t in &lapsed {
            self.forget(t);
        }
        lapsed.len()
    }

    /// How many phones are registered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_token.len()
    }

    /// Whether none are.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_token.is_empty()
    }

    /// Write every live registration, for a restart (D-049).
    pub fn snapshot(&self, w: &mut Writer) {
        w.u32(self.by_token.len() as u32);
        for entry in self.by_token.values() {
            w.u8(u8::from(entry.target.production))
                .bytes16(&entry.target.alert_token)
                .bytes16(&entry.target.voip_token)
                .u64(entry.expires_at)
                .u32(entry.queues.len() as u32);
            for q in &entry.queues {
                w.raw(q);
            }
        }
    }

    /// Read what [`PushRegistry::snapshot`] wrote, keeping only the live.
    pub fn restore(&mut self, r: &mut Reader, now: u64) -> RelayResult<usize> {
        let n = r.u32().map_err(|_| RelayError::Malformed)? as usize;
        if n > MAX_TARGETS {
            return Err(RelayError::Malformed);
        }
        let mut kept = 0;
        for _ in 0..n {
            let production = r.u8().map_err(|_| RelayError::Malformed)? != 0;
            let alert_token = r.bytes16().map_err(|_| RelayError::Malformed)?.to_vec();
            let voip_token = r.bytes16().map_err(|_| RelayError::Malformed)?.to_vec();
            let expires_at = r.u64().map_err(|_| RelayError::Malformed)?;
            let count = r.u32().map_err(|_| RelayError::Malformed)? as usize;
            if alert_token.is_empty()
                || alert_token.len() > MAX_TOKEN_LEN
                || voip_token.len() > MAX_TOKEN_LEN
                || count > MAX_QUEUES_PER_TARGET
            {
                return Err(RelayError::Malformed);
            }
            let mut queues = BTreeSet::new();
            for _ in 0..count {
                queues.insert(r.array::<16>().map_err(|_| RelayError::Malformed)?);
            }
            if expires_at <= now {
                continue;
            }
            for q in &queues {
                self.by_queue.insert(*q, alert_token.clone());
            }
            self.by_token.insert(
                alert_token.clone(),
                Entry {
                    target: Arc::new(PushTarget {
                        production,
                        alert_token,
                        voip_token,
                    }),
                    queues,
                    expires_at,
                },
            );
            kept += 1;
        }
        Ok(kept)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(token: u8, replace: bool, queues: &[u8]) -> PushRegistration {
        PushRegistration {
            production: false,
            replace,
            alert_token: vec![token; 32],
            voip_token: vec![token ^ 0xFF; 32],
            queues: queues.iter().map(|q| [*q; 16]).collect(),
            claims: Vec::new(),
        }
    }

    #[test]
    fn a_registered_mailbox_finds_its_phone_until_it_lapses() {
        let mut p = PushRegistry::default();
        p.register(&reg(1, true, &[10, 11]), 100).unwrap();
        assert_eq!(
            p.target_for(&[10; 16], 101).unwrap().alert_token,
            vec![1; 32]
        );
        assert!(p.target_for(&[12; 16], 101).is_none());
        assert!(p
            .target_for(&[10; 16], 100 + REGISTRATION_TTL_SECONDS)
            .is_none());
        assert_eq!(p.sweep(100 + REGISTRATION_TTL_SECONDS), 1);
        assert!(p.is_empty());
    }

    #[test]
    fn replacing_forgets_the_old_mailboxes_and_adding_keeps_them() {
        let mut p = PushRegistry::default();
        p.register(&reg(1, true, &[10, 11]), 0).unwrap();
        p.register(&reg(1, false, &[12]), 0).unwrap();
        assert!(p.target_for(&[11; 16], 1).is_some());
        assert!(p.target_for(&[12; 16], 1).is_some());
        p.register(&reg(1, true, &[13]), 0).unwrap();
        assert!(p.target_for(&[10; 16], 1).is_none());
        assert!(p.target_for(&[13; 16], 1).is_some());
    }

    #[test]
    fn a_mailbox_claimed_by_another_phone_moves() {
        let mut p = PushRegistry::default();
        p.register(&reg(1, true, &[10]), 0).unwrap();
        p.register(&reg(2, true, &[10]), 0).unwrap();
        assert_eq!(p.target_for(&[10; 16], 1).unwrap().alert_token, vec![2; 32]);
        // Forgetting the first phone does not take the mailbox from the second.
        p.forget(&[1; 32]);
        assert!(p.target_for(&[10; 16], 1).is_some());
    }

    #[test]
    fn registrations_survive_a_snapshot() {
        let mut p = PushRegistry::default();
        p.register(&reg(1, true, &[10, 11]), 0).unwrap();
        p.register(&reg(2, true, &[12]), 0).unwrap();
        let mut w = Writer::new();
        p.snapshot(&mut w);
        let bytes = w.finish();
        let mut q = PushRegistry::default();
        assert_eq!(q.restore(&mut Reader::new(&bytes), 5).unwrap(), 2);
        assert_eq!(
            q.target_for(&[11; 16], 6).unwrap().voip_token,
            vec![0xFE; 32]
        );
        // Lapsed ones are not brought back.
        let mut r = PushRegistry::default();
        assert_eq!(
            r.restore(&mut Reader::new(&bytes), REGISTRATION_TTL_SECONDS)
                .unwrap(),
            0
        );
    }
}
