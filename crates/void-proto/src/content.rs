//! What a decrypted message actually contains.
//!
//! Before calls existed, a ratchet plaintext was a bare UTF-8 string and the
//! receiver simply assumed so. That works exactly until something other than
//! text needs to travel the same way, at which point "assume it is text" turns
//! every non-text message into either a decoding error or, worse, mojibake
//! shown to a user as if a contact had sent it.
//!
//! So a plaintext now carries a one-byte kind ahead of its body. This is a
//! wire-format change with no backward compatibility, which is why
//! [`crate::handshake::PROTOCOL_ID`] changed with it: two clients that
//! disagree about this framing must fail to handshake rather than succeed and
//! then misread each other.
//!
//! ## Why the kind is inside the encryption
//!
//! It would be marginally simpler to put a content type in the record header,
//! where fragmentation could see it. It would also tell the relay which of
//! your messages are calls. The kind byte is inside the ratchet ciphertext, so
//! a signalling message and a text message are identical on the wire, in size
//! and in every observable field.

use alloc::string::String;
use alloc::vec::Vec;

use crate::attachment::Attachment;
use crate::call::CallSignal;
use crate::group::GroupMessage;
use crate::receipt::Receipt;
use crate::{ProtoError, Result};

/// The kind byte prefixed to every ratchet plaintext.
const KIND_TEXT: u8 = 1;
const KIND_CALL: u8 = 2;
const KIND_ATTACHMENT: u8 = 3;
const KIND_GROUP: u8 = 4;
const KIND_CONFIRM: u8 = 5;
const KIND_PROFILE: u8 = 6;
const KIND_TIMER: u8 = 7;
const KIND_RECEIPT: u8 = 8;

/// A decrypted message's contents.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Content {
    /// An ordinary text message.
    Text(String),
    /// Call setup or teardown. Never shown to the user as a message.
    Call(CallSignal),
    /// A file, by reference: where its sealed blob is parked on the relay and
    /// the key that opens it (`crate::attachment`, D-032).
    Attachment(Attachment),
    /// Something for a group: its state, a post, or a member leaving
    /// (`crate::group`, D-035).
    Group(GroupMessage),
    /// "I have this session, and it is the one I am using" (D-038). Sent by
    /// whoever accepts a handshake, so the person who scanned learns they
    /// are connected, and when two sessions with one contact are in play, so
    /// both ends settle on the same one. Never shown. A client older than
    /// this kind cannot decode it and drops it, which is all it needs to do.
    Confirm,
    /// The sender's profile picture, by reference like any file
    /// (`crate::attachment`) — or none, when they removed it (D-042). Never
    /// shown as a message. A client older than this kind drops it, and shows
    /// the initial it always showed.
    Profile(Option<Attachment>),
    /// The conversation's disappearing-message timer, set by the sender
    /// (D-047): a timer code, zero for off. Both ends then keep new messages
    /// only that long. A client older than this kind drops it, and keeps
    /// messages as its own settings say.
    Timer(u8),
    /// "These messages of yours reached me" or "…I have read them"
    /// (D-051), naming each by its reference (`crate::receipt`). Never shown
    /// as a message.
    Receipt(Receipt),
}

impl Content {
    /// Frame this content for encryption.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Content::Text(t) => {
                out.push(KIND_TEXT);
                out.extend_from_slice(t.as_bytes());
            }
            Content::Call(signal) => {
                out.push(KIND_CALL);
                out.extend_from_slice(&signal.encode());
            }
            Content::Attachment(attachment) => {
                out.push(KIND_ATTACHMENT);
                out.extend_from_slice(&attachment.encode());
            }
            Content::Group(message) => {
                out.push(KIND_GROUP);
                out.extend_from_slice(&message.encode());
            }
            Content::Confirm => out.push(KIND_CONFIRM),
            Content::Timer(code) => {
                out.push(KIND_TIMER);
                out.push(*code);
            }
            Content::Receipt(receipt) => {
                out.push(KIND_RECEIPT);
                out.extend_from_slice(&receipt.encode());
            }
            Content::Profile(picture) => {
                out.push(KIND_PROFILE);
                match picture {
                    Some(attachment) => {
                        out.push(1);
                        out.extend_from_slice(&attachment.encode());
                    }
                    None => out.push(0),
                }
            }
        }
        out
    }

    /// Parse a decrypted plaintext.
    ///
    /// An unknown kind is an error rather than something to skip past: a
    /// future version's message type must surface as "this client cannot read
    /// that" and not be silently dropped, which would look to the sender like
    /// delivery.
    pub fn decode(bytes: &[u8]) -> Result<Content> {
        let (&kind, body) = bytes.split_first().ok_or(ProtoError::Malformed)?;
        match kind {
            KIND_TEXT => {
                let text = core::str::from_utf8(body).map_err(|_| ProtoError::Malformed)?;
                Ok(Content::Text(String::from(text)))
            }
            KIND_CALL => Ok(Content::Call(CallSignal::decode(body)?)),
            KIND_ATTACHMENT => Ok(Content::Attachment(Attachment::decode(body)?)),
            KIND_GROUP => Ok(Content::Group(GroupMessage::decode(body)?)),
            KIND_CONFIRM if body.is_empty() => Ok(Content::Confirm),
            KIND_TIMER if body.len() == 1 => Ok(Content::Timer(body[0])),
            KIND_RECEIPT => Ok(Content::Receipt(Receipt::decode(body)?)),
            KIND_PROFILE => match body.split_first() {
                Some((0, [])) => Ok(Content::Profile(None)),
                Some((1, rest)) => Ok(Content::Profile(Some(Attachment::decode(rest)?))),
                _ => Err(ProtoError::Malformed),
            },
            _ => Err(ProtoError::Malformed),
        }
    }

    /// Convenience for the common case.
    #[must_use]
    pub fn text(s: &str) -> Content {
        Content::Text(String::from(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::call::{CallEnd, CallOffer, EndReason};

    #[test]
    fn text_roundtrips() {
        let c = Content::text("hello, and also 🜃");
        assert_eq!(Content::decode(&c.encode()).unwrap(), c);
    }

    #[test]
    fn a_confirmation_is_one_byte_and_carries_nothing() {
        assert_eq!(Content::Confirm.encode(), [KIND_CONFIRM].to_vec());
        assert_eq!(Content::decode(&[KIND_CONFIRM]).unwrap(), Content::Confirm);
        assert!(Content::decode(&[KIND_CONFIRM, 0]).is_err());
    }

    #[test]
    fn a_timer_is_one_code_byte() {
        for code in 0u8..=4 {
            let c = Content::Timer(code);
            assert_eq!(c.encode(), [KIND_TIMER, code].to_vec());
            assert_eq!(Content::decode(&c.encode()).unwrap(), c);
        }
        assert!(Content::decode(&[KIND_TIMER]).is_err());
        assert!(Content::decode(&[KIND_TIMER, 1, 2]).is_err());
    }

    #[test]
    fn an_empty_text_message_survives() {
        let c = Content::text("");
        assert_eq!(Content::decode(&c.encode()).unwrap(), c);
    }

    #[test]
    fn call_signals_roundtrip() {
        let offer = CallOffer::new("abc.onion", 9999, 1_700_000_000, false).unwrap();
        let c = Content::Call(CallSignal::Offer(offer));
        assert_eq!(Content::decode(&c.encode()).unwrap(), c);

        let e = Content::Call(CallSignal::End(CallEnd {
            call_id: [4u8; 16],
            reason: EndReason::HungUp,
        }));
        assert_eq!(Content::decode(&e.encode()).unwrap(), e);
    }

    #[test]
    fn a_call_signal_is_never_mistaken_for_text() {
        // The failure this framing exists to prevent: signalling bytes shown
        // to a user as a message from their contact.
        let offer = CallOffer::new("abc.onion", 1, 1_700_000_000, true).unwrap();
        let encoded = Content::Call(CallSignal::Offer(offer)).encode();
        match Content::decode(&encoded).unwrap() {
            Content::Call(_) => {}
            other => panic!("signalling decoded as something else: {other:?}"),
        }
    }

    #[test]
    fn an_attachment_roundtrips_and_is_never_mistaken_for_text() {
        use crate::attachment::{Attachment, AttachmentSecrets};
        let secrets = AttachmentSecrets::generate().unwrap();
        let a = Attachment::new(&secrets, 42, "notes.txt", "text/plain", 0, 0, "see this").unwrap();
        let c = Content::Attachment(a);
        let decoded = Content::decode(&c.encode()).unwrap();
        assert_eq!(decoded, c);
        assert!(matches!(decoded, Content::Attachment(_)));
    }

    #[test]
    fn a_profile_picture_or_its_removal_roundtrips() {
        use crate::attachment::{Attachment, AttachmentSecrets};
        let secrets = AttachmentSecrets::generate().unwrap();
        let a =
            Attachment::new(&secrets, 20_000, "profile.jpg", "image/jpeg", 512, 512, "").unwrap();
        let set = Content::Profile(Some(a));
        assert_eq!(Content::decode(&set.encode()).unwrap(), set);
        let removed = Content::Profile(None);
        assert_eq!(removed.encode(), [KIND_PROFILE, 0].to_vec());
        assert_eq!(Content::decode(&removed.encode()).unwrap(), removed);
        assert!(Content::decode(&[KIND_PROFILE]).is_err());
        assert!(Content::decode(&[KIND_PROFILE, 0, 0]).is_err());
        assert!(Content::decode(&[KIND_PROFILE, 2]).is_err());
    }

    #[test]
    fn an_empty_plaintext_is_malformed() {
        assert!(Content::decode(&[]).is_err());
    }

    #[test]
    fn an_unknown_kind_is_an_error_not_a_silent_drop() {
        assert!(Content::decode(&[99, 1, 2, 3]).is_err());
    }

    #[test]
    fn invalid_utf8_in_a_text_message_is_refused() {
        assert!(Content::decode(&[KIND_TEXT, 0xff, 0xfe]).is_err());
    }

    #[test]
    fn text_and_call_of_the_same_length_are_indistinguishable_in_shape() {
        // Both are "one kind byte then a body" — nothing about the framing
        // itself separates them, which is what keeps the relay unable to tell
        // a call from a message.
        let a = Content::text("xxxx").encode();
        assert_eq!(a[0], KIND_TEXT);
        let b = Content::Call(CallSignal::End(CallEnd {
            call_id: [0u8; 16],
            reason: EndReason::Missed,
        }))
        .encode();
        assert_eq!(b[0], KIND_CALL);
    }
}
