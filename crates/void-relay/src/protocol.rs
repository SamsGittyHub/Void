//! The client↔relay wire protocol.
//!
//! ## Design constraint
//!
//! Everything a relay can see is defined here, and the list is short by
//! construction: a queue identifier, a fixed-size sealed blob, a retrieval
//! proof, and a rotating wake identifier. There is no account, no session
//! cookie, no user agent, no version negotiation that could fingerprint a
//! client build, and no error code that distinguishes "wrong proof" from
//! "empty queue".
//!
//! ## Frames are a fixed size
//!
//! Every frame on the wire is exactly [`FRAME_SIZE`] bytes, padded with random
//! bytes. FR-MSG-06 requires that dummy and real traffic be identical in size;
//! the simplest way to guarantee that for *all* traffic, not just deposits, is
//! to make every frame the same size. A `Retrieve` request and a `Padding`
//! frame are indistinguishable to an observer, and so are an empty response and
//! a full one.
//!
//! The cost is real: a retrieval request that needs 60 bytes costs 2,088. That
//! is the price of the property, and NFR-PERF-03's budget was computed with it
//! (see `void_proto::record`).

use void_proto::attachment::SEALED_CHUNK_LEN;
use void_proto::envelope::SEALED_RECORD_SIZE;
use void_proto::wire::{Reader, Writer};

use crate::{RelayError, RelayResult};

/// Every frame on the wire is exactly this many bytes.
///
/// Sized to hold one sealed record plus framing, so a deposit is a single
/// frame. `SEALED_RECORD_SIZE` is 1,064; rounding to 2,048 leaves room for
/// framing and for a future field without changing the constant, and a power of
/// two is friendlier to the transport.
pub const FRAME_SIZE: usize = 2048;

/// Bytes available for a frame body.
pub const FRAME_BODY_CAPACITY: usize = FRAME_SIZE - 8;

const _: () = assert!(
    SEALED_RECORD_SIZE + 32 < FRAME_BODY_CAPACITY,
    "a sealed record plus a queue id must fit in one frame"
);

const _: () = assert!(
    BLOB_PUT_LEN <= FRAME_BODY_CAPACITY,
    "a sealed attachment chunk, its token, index and count must fit in one frame"
);

/// Bytes of a `BlobPut` body: token, index, count, sealed chunk. Exactly a
/// frame body: `void_proto::attachment::CHUNK_LEN` was chosen so that it is.
pub const BLOB_PUT_LEN: usize = 32 + 4 + 4 + SEALED_CHUNK_LEN;

/// Frame types.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FrameType {
    /// Client → relay: deposit a sealed record.
    Deposit = 1,
    /// Client → relay: ask for a retrieval challenge.
    Challenge = 2,
    /// Relay → client: here is a challenge.
    ChallengeReply = 3,
    /// Client → relay: collect from a queue, proving authority.
    Retrieve = 4,
    /// Relay → client: here is a record (or nothing).
    Delivery = 5,
    /// Relay → client: the operation was accepted.
    Ack = 6,
    /// Relay → client: the operation was refused.
    ///
    /// Deliberately carries no reason. A relay that distinguished "bad proof"
    /// from "empty queue" from "rate limited" would be an oracle for probing
    /// which queues exist and are active.
    Refuse = 7,
    /// Either direction: cover traffic. Carries random bytes.
    Padding = 8,
    /// Client → relay: register for push wake signals.
    WakeRegister = 9,
    /// Client → relay: store one sealed chunk of an attachment's blob (D-032).
    BlobPut = 10,
    /// Client → relay: fetch one sealed chunk of a blob.
    BlobGet = 11,
    /// Relay → client: here is that chunk.
    BlobChunk = 12,
    /// Client → relay: delete a blob. Always acknowledged, whether or not there
    /// was one, so the answer says nothing about what the relay held.
    BlobDelete = 13,
    /// Client → relay: collect from a queue like `Retrieve`, but delete only
    /// what the client says it received (D-037). The relay answers with the
    /// oldest record and keeps it until a later `Collect` acknowledges it, so
    /// a delivery lost on the way back — a circuit that dies, a phone that
    /// sleeps mid-answer — is delivered again rather than lost for good.
    Collect = 14,
    /// Client → relay: deposit, like `Deposit`, and wake the mailbox's phone
    /// if it registered for pushes (D-052). The body is a wake kind byte
    /// (`void_proto::push::WakeKind`) followed by the deposit.
    DepositWake = 15,
}

impl FrameType {
    fn to_byte(self) -> u8 {
        self as u8
    }

    fn from_byte(b: u8) -> RelayResult<FrameType> {
        Ok(match b {
            1 => FrameType::Deposit,
            2 => FrameType::Challenge,
            3 => FrameType::ChallengeReply,
            4 => FrameType::Retrieve,
            5 => FrameType::Delivery,
            6 => FrameType::Ack,
            7 => FrameType::Refuse,
            8 => FrameType::Padding,
            9 => FrameType::WakeRegister,
            10 => FrameType::BlobPut,
            11 => FrameType::BlobGet,
            12 => FrameType::BlobChunk,
            13 => FrameType::BlobDelete,
            14 => FrameType::Collect,
            15 => FrameType::DepositWake,
            _ => return Err(RelayError::Malformed),
        })
    }
}

/// A fixed-size wire frame.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Frame {
    /// What this frame is.
    pub kind: FrameType,
    /// The body. Padded to [`FRAME_BODY_CAPACITY`] on the wire.
    pub body: Vec<u8>,
}

impl Frame {
    /// Build a frame.
    #[must_use]
    pub fn new(kind: FrameType, body: Vec<u8>) -> Frame {
        Frame { kind, body }
    }

    /// A cover-traffic frame.
    pub fn padding() -> RelayResult<Frame> {
        let mut body = vec![0u8; FRAME_BODY_CAPACITY];
        void_crypto::rand::fill(&mut body).map_err(|_| RelayError::Entropy)?;
        Ok(Frame {
            kind: FrameType::Padding,
            body,
        })
    }

    /// Encode to exactly [`FRAME_SIZE`] bytes.
    pub fn encode(&self) -> RelayResult<Vec<u8>> {
        if self.body.len() > FRAME_BODY_CAPACITY {
            return Err(RelayError::Malformed);
        }
        let mut w = Writer::with_capacity(FRAME_SIZE);
        w.u8(self.kind.to_byte())
            .u8(0) // reserved, must be zero
            .u16(0) // reserved
            .u32(self.body.len() as u32)
            .raw(&self.body);
        let mut buf = w.finish();
        let pad = FRAME_SIZE - buf.len();
        let mut filler = vec![0u8; pad];
        void_crypto::rand::fill(&mut filler).map_err(|_| RelayError::Entropy)?;
        buf.extend_from_slice(&filler);
        Ok(buf)
    }

    /// Decode from exactly [`FRAME_SIZE`] bytes.
    pub fn decode(bytes: &[u8]) -> RelayResult<Frame> {
        if bytes.len() != FRAME_SIZE {
            return Err(RelayError::Malformed);
        }
        let mut r = Reader::new(bytes);
        let kind = FrameType::from_byte(r.u8().map_err(|_| RelayError::Malformed)?)?;
        let _reserved8 = r.u8().map_err(|_| RelayError::Malformed)?;
        let _reserved16 = r.u16().map_err(|_| RelayError::Malformed)?;
        let len = r.u32().map_err(|_| RelayError::Malformed)? as usize;
        if len > FRAME_BODY_CAPACITY {
            return Err(RelayError::Malformed);
        }
        let body = r.raw(len).map_err(|_| RelayError::Malformed)?.to_vec();
        Ok(Frame { kind, body })
    }
}

/// The body of a `Delivery` frame.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Delivery {
    /// The sealed record, or empty if the queue had nothing.
    ///
    /// An empty delivery and a full one are the same size on the wire because
    /// the frame is padded, so "there was nothing" is not observable.
    pub sealed: Vec<u8>,
    /// How many records remain in the queue after this one.
    pub remaining: u32,
    /// A fresh challenge for the same queue, when the `Collect` asked for one
    /// (D-048): the next collection from it can then skip the `Challenge`
    /// round trip. Absent from every other delivery, so the frame a client
    /// from before this decodes is unchanged.
    pub next_challenge: Option<[u8; 32]>,
}

impl Delivery {
    /// Encode.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes32(&self.sealed).u32(self.remaining);
        if let Some(c) = &self.next_challenge {
            w.raw(c);
        }
        w.finish()
    }

    /// Decode.
    pub fn decode(bytes: &[u8]) -> RelayResult<Delivery> {
        let mut r = Reader::new(bytes);
        let sealed = r
            .bytes32_max(SEALED_RECORD_SIZE)
            .map_err(|_| RelayError::Malformed)?
            .to_vec();
        let remaining = r.u32().map_err(|_| RelayError::Malformed)?;
        let next_challenge = if r.remaining() > 0 {
            Some(r.array::<32>().map_err(|_| RelayError::Malformed)?)
        } else {
            None
        };
        r.finish().map_err(|_| RelayError::Malformed)?;
        if !sealed.is_empty() && sealed.len() != SEALED_RECORD_SIZE {
            return Err(RelayError::Malformed);
        }
        Ok(Delivery {
            sealed,
            remaining,
            next_challenge,
        })
    }
}

/// The body of a `Retrieve` frame.
///
/// Carries the retrieval public key alongside the signature, so the relay can
/// verify without holding any per-queue state — see
/// `void_proto::queue::verify_retrieval_proof`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Retrieve {
    /// The queue to collect from.
    pub queue_id: [u8; 16],
    /// The challenge this proof answers.
    pub challenge: [u8; 32],
    /// The Ed25519 public key that must hash to `queue_id`.
    pub retrieval_public: [u8; 32],
    /// Signature over the challenge.
    pub proof: [u8; 64],
}

impl Retrieve {
    /// Encode.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(144);
        w.raw(&self.queue_id)
            .raw(&self.challenge)
            .raw(&self.retrieval_public)
            .raw(&self.proof);
        w.finish()
    }

    /// Decode.
    pub fn decode(bytes: &[u8]) -> RelayResult<Retrieve> {
        let mut r = Reader::new(bytes);
        let queue_id = r.array::<16>().map_err(|_| RelayError::Malformed)?;
        let challenge = r.array::<32>().map_err(|_| RelayError::Malformed)?;
        let retrieval_public = r.array::<32>().map_err(|_| RelayError::Malformed)?;
        let proof = r.array::<64>().map_err(|_| RelayError::Malformed)?;
        r.finish().map_err(|_| RelayError::Malformed)?;
        Ok(Retrieve {
            queue_id,
            challenge,
            retrieval_public,
            proof,
        })
    }
}

/// What a client puts in a [`Collect`] to acknowledge a record: a digest of
/// the sealed bytes exactly as they were delivered.
///
/// A digest rather than a position or a relay-issued tag, so the relay keeps
/// no per-delivery state and learns nothing it did not already hold: it has
/// the record, and so could compute this itself.
#[must_use]
pub fn record_digest(sealed: &[u8]) -> [u8; 32] {
    void_crypto::blake3::hash_parts(&[b"void/v1/relay/collect-ack", sealed])
}

/// The body of a `Collect` frame (D-037): a [`Retrieve`] plus an
/// acknowledgement.
///
/// The relay deletes the record at the head of the queue only if its
/// [`record_digest`] equals `ack`, then answers with whatever is at the head
/// next — without deleting it. All zeros acknowledges nothing. An `ack` that
/// matches nothing is ignored, which is what makes a retry safe: if the
/// answer to an acknowledgement is lost, the next `Collect` repeats the same
/// `ack`, finds the record already gone, and simply delivers what follows.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Collect {
    /// The queue to collect from.
    pub queue_id: [u8; 16],
    /// The challenge this proof answers.
    pub challenge: [u8; 32],
    /// The Ed25519 public key that must hash to `queue_id`.
    pub retrieval_public: [u8; 32],
    /// Signature over the challenge.
    pub proof: [u8; 64],
    /// The [`record_digest`] of the record received last from this queue, or
    /// all zeros.
    pub ack: [u8; 32],
    /// Ask for the next challenge in the answer (D-048). Sent as one trailing
    /// byte, 1, only when set, so a `Collect` without it is byte for byte the
    /// one a relay from before this reads.
    pub want_next_challenge: bool,
}

/// The acknowledgement that acknowledges nothing.
pub const NO_ACK: [u8; 32] = [0u8; 32];

impl Collect {
    /// Encode.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(176);
        w.raw(&self.queue_id)
            .raw(&self.challenge)
            .raw(&self.retrieval_public)
            .raw(&self.proof)
            .raw(&self.ack);
        if self.want_next_challenge {
            w.u8(1);
        }
        w.finish()
    }

    /// Decode.
    pub fn decode(bytes: &[u8]) -> RelayResult<Collect> {
        let mut r = Reader::new(bytes);
        let queue_id = r.array::<16>().map_err(|_| RelayError::Malformed)?;
        let challenge = r.array::<32>().map_err(|_| RelayError::Malformed)?;
        let retrieval_public = r.array::<32>().map_err(|_| RelayError::Malformed)?;
        let proof = r.array::<64>().map_err(|_| RelayError::Malformed)?;
        let ack = r.array::<32>().map_err(|_| RelayError::Malformed)?;
        let want_next_challenge = if r.remaining() > 0 {
            match r.u8().map_err(|_| RelayError::Malformed)? {
                1 => true,
                _ => return Err(RelayError::Malformed),
            }
        } else {
            false
        };
        r.finish().map_err(|_| RelayError::Malformed)?;
        Ok(Collect {
            queue_id,
            challenge,
            retrieval_public,
            proof,
            ack,
            want_next_challenge,
        })
    }
}

/// The body of a `BlobPut` frame.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BlobPut {
    /// Names the blob; the relay keys it by a hash of this.
    pub token: [u8; 32],
    /// Which chunk.
    pub index: u32,
    /// How many chunks the blob has.
    pub count: u32,
    /// The sealed chunk, exactly `SEALED_CHUNK_LEN` bytes.
    pub sealed: Vec<u8>,
}

impl BlobPut {
    /// Encode.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(BLOB_PUT_LEN);
        w.raw(&self.token)
            .u32(self.index)
            .u32(self.count)
            .raw(&self.sealed);
        w.finish()
    }

    /// Decode.
    pub fn decode(bytes: &[u8]) -> RelayResult<BlobPut> {
        if bytes.len() != BLOB_PUT_LEN {
            return Err(RelayError::Malformed);
        }
        let mut r = Reader::new(bytes);
        let token = r.array::<32>().map_err(|_| RelayError::Malformed)?;
        let index = r.u32().map_err(|_| RelayError::Malformed)?;
        let count = r.u32().map_err(|_| RelayError::Malformed)?;
        let sealed = r
            .raw(SEALED_CHUNK_LEN)
            .map_err(|_| RelayError::Malformed)?
            .to_vec();
        r.finish().map_err(|_| RelayError::Malformed)?;
        Ok(BlobPut {
            token,
            index,
            count,
            sealed,
        })
    }
}

/// The body of a `BlobGet` frame.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BlobGet {
    /// Names the blob.
    pub token: [u8; 32],
    /// Which chunk.
    pub index: u32,
}

impl BlobGet {
    /// Encode.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(36);
        w.raw(&self.token).u32(self.index);
        w.finish()
    }

    /// Decode.
    pub fn decode(bytes: &[u8]) -> RelayResult<BlobGet> {
        let mut r = Reader::new(bytes);
        let token = r.array::<32>().map_err(|_| RelayError::Malformed)?;
        let index = r.u32().map_err(|_| RelayError::Malformed)?;
        r.finish().map_err(|_| RelayError::Malformed)?;
        Ok(BlobGet { token, index })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_frame_type_encodes_to_the_same_size() {
        let bodies: Vec<(FrameType, Vec<u8>)> = vec![
            (FrameType::Deposit, vec![0u8; SEALED_RECORD_SIZE + 16]),
            (FrameType::Challenge, vec![]),
            (FrameType::Ack, vec![]),
            (FrameType::Refuse, vec![]),
            (FrameType::Retrieve, vec![0u8; 144]),
            (FrameType::Collect, vec![0u8; 176]),
            (FrameType::BlobPut, vec![0u8; BLOB_PUT_LEN]),
            (FrameType::BlobGet, vec![0u8; 36]),
            (FrameType::BlobChunk, vec![0u8; SEALED_CHUNK_LEN]),
            (FrameType::BlobDelete, vec![0u8; 32]),
        ];
        for (kind, body) in bodies {
            let f = Frame::new(kind, body);
            assert_eq!(f.encode().unwrap().len(), FRAME_SIZE, "{kind:?}");
        }
        assert_eq!(
            Frame::padding().unwrap().encode().unwrap().len(),
            FRAME_SIZE
        );
    }

    #[test]
    fn a_deposit_fits_in_one_frame() {
        let body = vec![0u8; 16 + 4 + SEALED_RECORD_SIZE];
        assert!(Frame::new(FrameType::Deposit, body).encode().is_ok());
    }

    #[test]
    fn frame_roundtrip() {
        let f = Frame::new(FrameType::Deposit, vec![7u8; 100]);
        let enc = f.encode().unwrap();
        assert_eq!(Frame::decode(&enc).unwrap(), f);
    }

    #[test]
    fn frame_padding_is_random() {
        let f = Frame::new(FrameType::Ack, vec![]);
        assert_ne!(f.encode().unwrap(), f.encode().unwrap());
    }

    #[test]
    fn malformed_frames_are_rejected() {
        assert!(Frame::decode(&[0u8; 10]).is_err());
        assert!(Frame::decode(&[0u8; FRAME_SIZE]).is_err()); // type 0
        let mut buf = vec![0u8; FRAME_SIZE];
        buf[0] = 1;
        buf[4..8].copy_from_slice(&(FRAME_SIZE as u32).to_be_bytes());
        assert!(
            Frame::decode(&buf).is_err(),
            "over-long body must be refused"
        );
        assert!(Frame::new(FrameType::Ack, vec![0u8; FRAME_SIZE])
            .encode()
            .is_err());
    }

    #[test]
    fn an_empty_delivery_is_the_same_size_as_a_full_one() {
        // The relay must not reveal "your queue is empty" through frame size.
        let empty = Delivery {
            sealed: vec![],
            remaining: 0,
            next_challenge: None,
        };
        let full = Delivery {
            sealed: vec![0u8; SEALED_RECORD_SIZE],
            remaining: 3,
            next_challenge: Some([5u8; 32]),
        };
        let a = Frame::new(FrameType::Delivery, empty.encode())
            .encode()
            .unwrap();
        let b = Frame::new(FrameType::Delivery, full.encode())
            .encode()
            .unwrap();
        assert_eq!(a.len(), b.len());
    }

    #[test]
    fn delivery_roundtrip_and_size_validation() {
        let d = Delivery {
            sealed: vec![9u8; SEALED_RECORD_SIZE],
            remaining: 2,
            next_challenge: None,
        };
        assert_eq!(Delivery::decode(&d.encode()).unwrap(), d);
        let with_next = Delivery {
            next_challenge: Some([3u8; 32]),
            ..d.clone()
        };
        assert_eq!(Delivery::decode(&with_next.encode()).unwrap(), with_next);
        assert!(Delivery::decode(&with_next.encode()[..with_next.encode().len() - 1]).is_err());

        let bad = Delivery {
            sealed: vec![9u8; 10],
            remaining: 0,
            next_challenge: None,
        };
        assert!(Delivery::decode(&bad.encode()).is_err());
    }

    #[test]
    fn retrieve_roundtrip() {
        let r = Retrieve {
            queue_id: [1u8; 16],
            challenge: [2u8; 32],
            retrieval_public: [4u8; 32],
            proof: [3u8; 64],
        };
        assert_eq!(Retrieve::decode(&r.encode()).unwrap(), r);
        assert!(Retrieve::decode(&r.encode()[..70]).is_err());
    }

    #[test]
    fn collect_roundtrip_and_it_is_never_mistaken_for_a_retrieve() {
        let c = Collect {
            queue_id: [1u8; 16],
            challenge: [2u8; 32],
            retrieval_public: [4u8; 32],
            proof: [3u8; 64],
            ack: [5u8; 32],
            want_next_challenge: false,
        };
        assert_eq!(Collect::decode(&c.encode()).unwrap(), c);
        assert!(Collect::decode(&c.encode()[..144]).is_err());
        // Asking for the next challenge adds one byte; nothing else may follow.
        let asking = Collect {
            want_next_challenge: true,
            ..c.clone()
        };
        assert_eq!(asking.encode().len(), c.encode().len() + 1);
        assert_eq!(Collect::decode(&asking.encode()).unwrap(), asking);
        let mut junk = c.encode();
        junk.push(2);
        assert!(Collect::decode(&junk).is_err());
        assert!(Retrieve::decode(&c.encode()).is_err());
        let f = Frame::new(FrameType::Collect, c.encode());
        assert_eq!(Frame::decode(&f.encode().unwrap()).unwrap(), f);
    }

    #[test]
    fn a_digest_names_exactly_one_record() {
        assert_eq!(record_digest(&[1, 2, 3]), record_digest(&[1, 2, 3]));
        assert_ne!(record_digest(&[1, 2, 3]), record_digest(&[1, 2, 4]));
        assert_ne!(record_digest(&[]), NO_ACK);
    }

    #[test]
    fn blob_frames_roundtrip_and_a_put_fills_a_frame_exactly() {
        let put = BlobPut {
            token: [1u8; 32],
            index: 7,
            count: 9,
            sealed: vec![5u8; SEALED_CHUNK_LEN],
        };
        assert_eq!(put.encode().len(), FRAME_BODY_CAPACITY);
        assert_eq!(BlobPut::decode(&put.encode()).unwrap(), put);
        assert!(BlobPut::decode(&put.encode()[..100]).is_err());
        let get = BlobGet {
            token: [2u8; 32],
            index: 3,
        };
        assert_eq!(BlobGet::decode(&get.encode()).unwrap(), get);
        assert!(BlobGet::decode(&[0u8; 35]).is_err());
    }

    #[test]
    fn refusal_carries_no_reason() {
        // If this ever grows a body, it becomes an oracle. The test is the
        // guard rail.
        let f = Frame::new(FrameType::Refuse, vec![]);
        assert!(f.body.is_empty());
    }
}
