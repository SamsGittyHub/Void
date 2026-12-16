//! Delivery and read receipts (D-051).
//!
//! A receipt names the messages it is about by a *reference*: a hash of the
//! ratchet message that carried each one. The sender computed it from the
//! bytes it encrypted; the receiver computes it from the same bytes after
//! reassembly. Nothing about a message's identity is added to the message
//! itself, and nothing in a reference is meaningful to anyone without the
//! ciphertext — which only the two ends ever hold in full.
//!
//! ```text
//! Receipt = u8(kind) || u8(n) || n × raw(ref : 16)
//! kind    = 1 delivered | 2 read
//! ref     = BLAKE3(LABEL_RECEIPT_REF || ratchet_message)[0..16]
//! ```
//!
//! A receipt travels as an ordinary ratchet message (`Content::Receipt`),
//! so to the relay it is one more sealed record in a send slot that would
//! otherwise have carried cover. What it does reveal is to the contact only:
//! that a phone collected their message, and — when the reader allows read
//! receipts — when it was on screen.

use alloc::vec::Vec;

use void_crypto::kdf::LABEL_RECEIPT_REF;

use crate::wire::{Reader, Writer};
use crate::{ProtoError, Result};

/// The length of a message reference.
pub const REF_LEN: usize = 16;

/// A message's reference.
pub type MessageRef = [u8; REF_LEN];

/// At most this many references in one receipt: one record's worth.
pub const MAX_REFS: usize = 32;

/// The reference both ends compute for one ratchet message.
#[must_use]
pub fn message_ref(ratchet_message: &[u8]) -> MessageRef {
    let digest = void_crypto::blake3::hash_parts(&[LABEL_RECEIPT_REF, ratchet_message]);
    let mut out = [0u8; REF_LEN];
    out.copy_from_slice(&digest[..REF_LEN]);
    out
}

/// What a receipt says about the messages it names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReceiptKind {
    /// The receiver's phone has them.
    Delivered,
    /// The receiver has seen them.
    Read,
}

impl ReceiptKind {
    fn to_byte(self) -> u8 {
        match self {
            ReceiptKind::Delivered => 1,
            ReceiptKind::Read => 2,
        }
    }
    fn from_byte(b: u8) -> Result<ReceiptKind> {
        match b {
            1 => Ok(ReceiptKind::Delivered),
            2 => Ok(ReceiptKind::Read),
            _ => Err(ProtoError::Malformed),
        }
    }
}

/// A receipt for up to [`MAX_REFS`] messages.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Receipt {
    /// Delivered or read.
    pub kind: ReceiptKind,
    /// The messages it is about, at least one.
    pub refs: Vec<MessageRef>,
}

impl Receipt {
    /// Encode for a ratchet plaintext.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let refs = &self.refs[..self.refs.len().min(MAX_REFS)];
        let mut w = Writer::new();
        w.u8(self.kind.to_byte()).u8(refs.len() as u8);
        for r in refs {
            w.raw(r);
        }
        w.finish()
    }

    /// Decode; an empty receipt or one over [`MAX_REFS`] is malformed.
    pub fn decode(bytes: &[u8]) -> Result<Receipt> {
        let mut r = Reader::new(bytes);
        let kind = ReceiptKind::from_byte(r.u8()?)?;
        let n = usize::from(r.u8()?);
        if n == 0 || n > MAX_REFS {
            return Err(ProtoError::Malformed);
        }
        let mut refs = Vec::with_capacity(n);
        for _ in 0..n {
            refs.push(r.array::<REF_LEN>()?);
        }
        r.finish()?;
        Ok(Receipt { kind, refs })
    }

    /// Receipts for `refs`, [`MAX_REFS`] at a time.
    #[must_use]
    pub fn batches(kind: ReceiptKind, refs: &[MessageRef]) -> Vec<Receipt> {
        refs.chunks(MAX_REFS)
            .map(|c| Receipt {
                kind,
                refs: c.to_vec(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipts_roundtrip() {
        let r = Receipt {
            kind: ReceiptKind::Read,
            refs: alloc::vec![[1u8; 16], [2u8; 16]],
        };
        assert_eq!(Receipt::decode(&r.encode()).unwrap(), r);
    }

    #[test]
    fn empty_oversized_and_unknown_receipts_are_refused() {
        assert!(Receipt::decode(&[1, 0]).is_err());
        assert!(Receipt::decode(&[3, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
        let mut long = alloc::vec![1u8, 33];
        long.extend(core::iter::repeat_n(0u8, 33 * 16));
        assert!(Receipt::decode(&long).is_err());
        // Trailing bytes.
        let mut r = Receipt {
            kind: ReceiptKind::Delivered,
            refs: alloc::vec![[9u8; 16]],
        }
        .encode();
        r.push(0);
        assert!(Receipt::decode(&r).is_err());
    }

    #[test]
    fn a_reference_depends_on_every_byte() {
        let a = message_ref(b"one ratchet message");
        assert_eq!(a, message_ref(b"one ratchet message"));
        assert_ne!(a, message_ref(b"one ratchet messagf"));
    }

    #[test]
    fn many_refs_go_in_batches() {
        let refs: Vec<MessageRef> = (0..70u8).map(|i| [i; 16]).collect();
        let b = Receipt::batches(ReceiptKind::Delivered, &refs);
        assert_eq!(
            b.iter().map(|r| r.refs.len()).collect::<Vec<_>>(),
            [32, 32, 6]
        );
    }
}
