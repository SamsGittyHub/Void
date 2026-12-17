//! Push registration and wake hints (D-052).
//!
//! A phone that cannot keep Void running — an iPhone, once iOS suspends it —
//! learns that something is waiting only if the relay tells Apple to wake
//! it. For that the relay needs two things this module defines:
//!
//! - a **registration**: the phone's push tokens and the mailboxes it reads,
//!   so a deposit into one of them can be turned into a push to it;
//! - a **wake hint** on a deposit: whether it is a message someone should be
//!   told about, a call that should ring, or nothing (a receipt, a
//!   confirmation, a profile picture). Without it every control message
//!   would buzz the phone.
//!
//! ## What this costs, stated once
//!
//! A registration tells the relay which mailboxes belong to one phone — for
//! the next week, since mailboxes are known in advance — which D-048 had
//! otherwise kept from it. A hint tells it which deposits are real messages
//! and which are calls. Apple learns when the phone is woken, and nothing
//! else: a push carries no sender, no text and no mailbox, only "a message"
//! or "a call".
//!
//! ```text
//! Registration = u8(version = 2) || u8(flags)
//!              || bytes16(alert_token) || bytes16(voip_token)
//!              || u8(n) || n × (raw(retrieval_public : 32) || raw(proof : 64))
//! proof        = Ed25519-Sign(queue's retrieval key,
//!                  "void/v1/push/claim" || bytes16(alert_token) || bytes16(voip_token))
//! flags        = 0x01 production APNs (else sandbox)
//!              | 0x02 replace: forget every mailbox this alert token had
//!
//! DepositWake  = u8(kind) || Deposit          kind = 1 message | 2 call
//! ```
//!
//! A registration too long for one frame goes as several: the first with
//! *replace*, the rest adding to it.
//!
//! Each mailbox is *claimed*: its retrieval public key, from which the relay
//! recomputes its id (as for a collection, PROTOCOL §4.2), and a signature
//! over the tokens with its retrieval key. So only a mailbox's owner can ask
//! to be woken for it — a contact, who knows the address because they
//! deposit there, cannot move it to their own phone — and a claim made for
//! one phone's tokens is no use with another's.

use alloc::vec::Vec;

use crate::queue::{verify_push_claim, QueueId, QueueSecret};
use crate::wire::{Reader, Writer};
use crate::{ProtoError, Result};

/// The most mailboxes in one registration frame.
/// Each is 96 bytes, and two 200-byte tokens must fit beside them in 2,040.
pub const MAX_QUEUES_PER_REGISTRATION: usize = 16;

/// The longest push token accepted (APNs tokens are 32 bytes today).
pub const MAX_TOKEN_LEN: usize = 200;

/// How long a relay keeps a registration that is not renewed, in seconds:
/// a little over the week of mailboxes a phone registers ahead.
pub const REGISTRATION_TTL_SECONDS: u64 = 8 * 24 * 60 * 60;

/// How many days of mailboxes a phone registers, today included.
pub const REGISTER_DAYS_AHEAD: u64 = 7;

/// The most random delay before a message push, in seconds: blunts the
/// tightest deposit-to-push timing correlation for anyone watching Apple's
/// side. A call is pushed at once; it has to ring.
pub const MAX_MESSAGE_PUSH_DELAY_SECONDS: u64 = 5;

/// What a deposit should wake its reader for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WakeKind {
    /// "New message".
    Message,
    /// Ring.
    Call,
}

impl WakeKind {
    /// The byte on the wire.
    #[must_use]
    pub fn to_byte(self) -> u8 {
        match self {
            WakeKind::Message => 1,
            WakeKind::Call => 2,
        }
    }

    /// Parse the byte on the wire.
    pub fn from_byte(b: u8) -> Result<WakeKind> {
        match b {
            1 => Ok(WakeKind::Message),
            2 => Ok(WakeKind::Call),
            _ => Err(ProtoError::Malformed),
        }
    }
}

const FLAG_PRODUCTION: u8 = 0x01;
const FLAG_REPLACE: u8 = 0x02;

/// One frame's worth of a phone's push registration.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PushRegistration {
    /// Apple's production service, or its sandbox (development builds).
    pub production: bool,
    /// Forget what this token had registered before this frame.
    pub replace: bool,
    /// The token for ordinary (alert) pushes. Identifies the phone.
    pub alert_token: Vec<u8>,
    /// The token for VoIP pushes, which ring through CallKit. May be empty.
    pub voip_token: Vec<u8>,
    /// Mailboxes to wake this phone for: what [`PushRegistration::decode`]
    /// verified `claims` to prove. Not encoded; derived from the claims.
    pub queues: Vec<QueueId>,
    /// Each mailbox's claim. What is encoded.
    pub claims: Vec<QueueClaim>,
}

/// Proof that a registration's maker owns one mailbox.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct QueueClaim {
    /// The mailbox's retrieval public key; its id is derived from it.
    pub retrieval_public: [u8; 32],
    /// A signature over the tokens with the mailbox's retrieval key.
    pub proof: [u8; 64],
}

/// What a claim signs: both tokens, so it cannot be moved to another phone.
fn claim_binding(alert_token: &[u8], voip_token: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes16(alert_token).bytes16(voip_token);
    w.finish()
}

impl PushRegistration {
    /// Encode.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let claims = &self.claims[..self.claims.len().min(MAX_QUEUES_PER_REGISTRATION)];
        let mut flags = 0u8;
        if self.production {
            flags |= FLAG_PRODUCTION;
        }
        if self.replace {
            flags |= FLAG_REPLACE;
        }
        let mut w = Writer::new();
        w.u8(2)
            .u8(flags)
            .bytes16(&self.alert_token)
            .bytes16(&self.voip_token)
            .u8(claims.len() as u8);
        for c in claims {
            w.raw(&c.retrieval_public).raw(&c.proof);
        }
        w.finish()
    }

    /// Decode and verify; refuses unknown versions and flags, empty or
    /// oversized tokens, and any claim that does not verify.
    pub fn decode(bytes: &[u8]) -> Result<PushRegistration> {
        let mut r = Reader::new(bytes);
        if r.u8()? != 2 {
            return Err(ProtoError::Malformed);
        }
        let flags = r.u8()?;
        if flags & !(FLAG_PRODUCTION | FLAG_REPLACE) != 0 {
            return Err(ProtoError::Malformed);
        }
        let alert_token = r.bytes16()?.to_vec();
        let voip_token = r.bytes16()?.to_vec();
        if alert_token.is_empty()
            || alert_token.len() > MAX_TOKEN_LEN
            || voip_token.len() > MAX_TOKEN_LEN
        {
            return Err(ProtoError::Malformed);
        }
        let n = usize::from(r.u8()?);
        if n > MAX_QUEUES_PER_REGISTRATION {
            return Err(ProtoError::Malformed);
        }
        let binding = claim_binding(&alert_token, &voip_token);
        let mut queues = Vec::with_capacity(n);
        let mut claims = Vec::with_capacity(n);
        for _ in 0..n {
            let claim = QueueClaim {
                retrieval_public: r.array::<32>()?,
                proof: r.array::<64>()?,
            };
            let id = verify_push_claim(&claim.retrieval_public, &binding, &claim.proof)
                .ok_or(ProtoError::Malformed)?;
            queues.push(id);
            claims.push(claim);
        }
        r.finish()?;
        Ok(PushRegistration {
            production: flags & FLAG_PRODUCTION != 0,
            replace: flags & FLAG_REPLACE != 0,
            alert_token,
            voip_token,
            queues,
            claims,
        })
    }

    /// A phone's whole registration, as frames: the first replaces, the rest
    /// add. Each mailbox is claimed with its own retrieval key.
    #[must_use]
    pub fn frames(
        production: bool,
        alert_token: &[u8],
        voip_token: &[u8],
        queues: &[QueueSecret],
    ) -> Vec<PushRegistration> {
        let binding = claim_binding(alert_token, voip_token);
        let mut out: Vec<PushRegistration> = queues
            .chunks(MAX_QUEUES_PER_REGISTRATION)
            .map(|c| PushRegistration {
                production,
                replace: false,
                alert_token: alert_token.to_vec(),
                voip_token: voip_token.to_vec(),
                queues: c.iter().map(QueueSecret::queue_id).collect(),
                claims: c
                    .iter()
                    .map(|q| QueueClaim {
                        retrieval_public: q.retrieval_public(),
                        proof: q.prove_push_claim(&binding),
                    })
                    .collect(),
            })
            .collect();
        if out.is_empty() {
            out.push(PushRegistration {
                production,
                replace: false,
                alert_token: alert_token.to_vec(),
                voip_token: voip_token.to_vec(),
                queues: Vec::new(),
                claims: Vec::new(),
            });
        }
        out[0].replace = true;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mailboxes(n: u8) -> Vec<QueueSecret> {
        (0..n)
            .map(|i| QueueSecret::from_parts([i; 32], 0))
            .collect()
    }

    #[test]
    fn a_registration_roundtrips_and_names_the_mailboxes_it_claims() {
        let boxes = mailboxes(2);
        let r = PushRegistration::frames(true, &[1u8; 32], &[2u8; 32], &boxes).remove(0);
        let decoded = PushRegistration::decode(&r.encode()).unwrap();
        assert_eq!(decoded, r);
        assert_eq!(
            decoded.queues,
            boxes.iter().map(QueueSecret::queue_id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_long_registration_is_split_and_only_the_first_replaces() {
        let boxes = mailboxes(40);
        let frames = PushRegistration::frames(false, &[9; 200], &[8; 200], &boxes);
        assert_eq!(frames.len(), 3);
        assert!(frames[0].replace && !frames[1].replace && !frames[2].replace);
        assert_eq!(frames.iter().map(|f| f.queues.len()).sum::<usize>(), 40);
        for f in &frames {
            assert!(
                f.encode().len() <= 2040,
                "fits a relay frame, longest tokens and all"
            );
            assert!(PushRegistration::decode(&f.encode()).is_ok());
        }
        // No mailboxes still makes one frame, which clears the old ones.
        let empty = PushRegistration::frames(false, &[9; 32], &[], &[]);
        assert_eq!(empty.len(), 1);
        assert!(empty[0].replace && empty[0].queues.is_empty());
    }

    #[test]
    fn a_claim_is_for_one_phone_and_only_the_owner_can_make_it() {
        let boxes = mailboxes(1);
        let mine = PushRegistration::frames(false, &[1; 32], &[2; 32], &boxes).remove(0);
        // Moved to another phone's tokens: refused.
        let moved = PushRegistration {
            alert_token: alloc::vec![7; 32],
            ..mine.clone()
        };
        assert!(PushRegistration::decode(&moved.encode()).is_err());
        let new_voip = PushRegistration {
            voip_token: alloc::vec![7; 32],
            ..mine.clone()
        };
        assert!(PushRegistration::decode(&new_voip.encode()).is_err());
        // Someone else's key for this mailbox: it addresses another mailbox,
        // so the claim covers only that one, never this.
        let other = QueueSecret::from_parts([99; 32], 0);
        let theirs = PushRegistration::frames(false, &[1; 32], &[2; 32], &[other]).remove(0);
        let decoded = PushRegistration::decode(&theirs.encode()).unwrap();
        assert_ne!(decoded.queues[0], boxes[0].queue_id());
        // A forged signature: refused.
        let mut forged = mine.clone();
        forged.claims[0].proof[0] ^= 1;
        assert!(PushRegistration::decode(&forged.encode()).is_err());
    }

    #[test]
    fn bad_registrations_are_refused() {
        let good = PushRegistration::frames(false, &[1u8; 32], &[], &[])
            .remove(0)
            .encode();
        let mut v = good.clone();
        v[0] = 1;
        assert!(PushRegistration::decode(&v).is_err(), "old version");
        let mut f = good.clone();
        f[1] = 0x80;
        assert!(PushRegistration::decode(&f).is_err(), "unknown flag");
        let no_token = PushRegistration {
            alert_token: Vec::new(),
            ..PushRegistration::decode(&good).unwrap()
        }
        .encode();
        assert!(PushRegistration::decode(&no_token).is_err(), "no token");
    }

    #[test]
    fn wake_kinds_roundtrip_and_others_are_refused() {
        for k in [WakeKind::Message, WakeKind::Call] {
            assert_eq!(WakeKind::from_byte(k.to_byte()).unwrap(), k);
        }
        assert!(WakeKind::from_byte(0).is_err());
        assert!(WakeKind::from_byte(3).is_err());
    }
}
