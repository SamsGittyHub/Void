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
//! Registration = u8(version = 1) || u8(flags)
//!              || bytes16(alert_token) || bytes16(voip_token)
//!              || u8(n) || n × raw(queue_id : 16)
//! flags        = 0x01 production APNs (else sandbox)
//!              | 0x02 replace: forget every mailbox this alert token had
//!
//! DepositWake  = u8(kind) || Deposit          kind = 1 message | 2 call
//! ```
//!
//! A registration too long for one frame goes as several: the first with
//! *replace*, the rest adding to it.

use alloc::vec::Vec;

use crate::queue::QueueId;
use crate::wire::{Reader, Writer};
use crate::{ProtoError, Result};

/// The most mailboxes in one registration frame.
pub const MAX_QUEUES_PER_REGISTRATION: usize = 96;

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
    /// Mailboxes to wake this phone for.
    pub queues: Vec<QueueId>,
}

impl PushRegistration {
    /// Encode.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let queues = &self.queues[..self.queues.len().min(MAX_QUEUES_PER_REGISTRATION)];
        let mut flags = 0u8;
        if self.production {
            flags |= FLAG_PRODUCTION;
        }
        if self.replace {
            flags |= FLAG_REPLACE;
        }
        let mut w = Writer::new();
        w.u8(1)
            .u8(flags)
            .bytes16(&self.alert_token)
            .bytes16(&self.voip_token)
            .u8(queues.len() as u8);
        for q in queues {
            w.raw(q);
        }
        w.finish()
    }

    /// Decode; refuses unknown versions and flags, empty or oversized tokens.
    pub fn decode(bytes: &[u8]) -> Result<PushRegistration> {
        let mut r = Reader::new(bytes);
        if r.u8()? != 1 {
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
        let mut queues = Vec::with_capacity(n);
        for _ in 0..n {
            queues.push(r.array::<16>()?);
        }
        r.finish()?;
        Ok(PushRegistration {
            production: flags & FLAG_PRODUCTION != 0,
            replace: flags & FLAG_REPLACE != 0,
            alert_token,
            voip_token,
            queues,
        })
    }

    /// A phone's whole registration, as frames: the first replaces, the rest
    /// add.
    #[must_use]
    pub fn frames(
        production: bool,
        alert_token: &[u8],
        voip_token: &[u8],
        queues: &[QueueId],
    ) -> Vec<PushRegistration> {
        let mut out: Vec<PushRegistration> = queues
            .chunks(MAX_QUEUES_PER_REGISTRATION)
            .map(|c| PushRegistration {
                production,
                replace: false,
                alert_token: alert_token.to_vec(),
                voip_token: voip_token.to_vec(),
                queues: c.to_vec(),
            })
            .collect();
        if out.is_empty() {
            out.push(PushRegistration {
                production,
                replace: false,
                alert_token: alert_token.to_vec(),
                voip_token: voip_token.to_vec(),
                queues: Vec::new(),
            });
        }
        out[0].replace = true;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_registration_roundtrips() {
        let r = PushRegistration {
            production: true,
            replace: true,
            alert_token: alloc::vec![1u8; 32],
            voip_token: alloc::vec![2u8; 32],
            queues: alloc::vec![[3u8; 16], [4u8; 16]],
        };
        assert_eq!(PushRegistration::decode(&r.encode()).unwrap(), r);
    }

    #[test]
    fn a_long_registration_is_split_and_only_the_first_replaces() {
        let queues: Vec<QueueId> = (0..200u8).map(|i| [i; 16]).collect();
        let frames = PushRegistration::frames(false, &[9; 32], &[], &queues);
        assert_eq!(frames.len(), 3);
        assert!(frames[0].replace && !frames[1].replace && !frames[2].replace);
        assert_eq!(frames.iter().map(|f| f.queues.len()).sum::<usize>(), 200);
        for f in &frames {
            assert!(f.encode().len() < 2040, "fits a relay frame");
        }
        // No mailboxes still makes one frame, which clears the old ones.
        let empty = PushRegistration::frames(false, &[9; 32], &[], &[]);
        assert_eq!(empty.len(), 1);
        assert!(empty[0].replace && empty[0].queues.is_empty());
    }

    #[test]
    fn bad_registrations_are_refused() {
        let good = PushRegistration {
            production: false,
            replace: true,
            alert_token: alloc::vec![1u8; 32],
            voip_token: Vec::new(),
            queues: Vec::new(),
        }
        .encode();
        let mut v = good.clone();
        v[0] = 2;
        assert!(PushRegistration::decode(&v).is_err(), "unknown version");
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
