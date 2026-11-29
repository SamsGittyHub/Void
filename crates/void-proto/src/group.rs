//! Group conversations (D-035): what travels inside a pairwise ratchet message
//! when it belongs to a group.
//!
//! There is no group key. A group message is sent once to each member, over
//! the ordinary pairwise session with that member, exactly as a one-to-one
//! message would be. So everything a pairwise session guarantees (forward
//! secrecy, post-compromise security, the post-quantum handshake, the
//! fixed-size records the relay sees) holds for every copy, and a relay
//! cannot tell a group message from any other.
//!
//! What this module defines is the small envelope that tells the receiver
//! which group a message belongs to and what it is:
//!
//! - [`GroupBody::State`]: the group's name and member list, from the member
//!   who made it (the *admin*). Only the admin changes membership, so there is
//!   one source of truth and no merge to get wrong. Each state has a higher
//!   `epoch` than the one before, and a receiver ignores anything older.
//! - [`GroupBody::Post`]: a text message or a file, with an id every copy
//!   shares, so a receiver that gets the same post twice shows it once.
//! - [`GroupBody::Leave`]: a member saying they have left.
//!
//! Members who are not each other's contacts have no session to send over.
//! The admin, who is a contact of every member, forwards each post it receives
//! to the members the author may not reach. A forwarded post names its author,
//! and the receiver accepts that claim only from the admin. That is the one
//! place a group asks for more trust than a pairwise conversation does, and
//! D-035 says so.

use alloc::string::String;
use alloc::vec::Vec;

use crate::attachment::Attachment;
use crate::wire::{Reader, Writer};
use crate::{ProtoError, Result};

/// The most members a group may have, its admin included. Every post costs
/// one pairwise message per member, so this is a traffic bound as much as a
/// size one.
pub const MAX_MEMBERS: usize = 32;
/// The longest group name, in bytes.
pub const MAX_NAME_LEN: usize = 64;
/// The longest member name carried in a state, in bytes.
pub const MAX_MEMBER_NAME_LEN: usize = 64;
/// The longest text in a post, in bytes. The same bound a stored message has.
pub const MAX_TEXT_LEN: usize = 64 * 1024;

const BODY_STATE: u8 = 1;
const BODY_POST: u8 = 2;
const BODY_LEAVE: u8 = 3;

const POST_TEXT: u8 = 1;
const POST_ATTACHMENT: u8 = 2;

/// A group's id: random, chosen by its admin, and never reused.
pub type GroupId = [u8; 32];
/// A post's id: random, shared by every copy of the post.
pub type PostId = [u8; 16];

/// One member, as the admin describes them.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Member {
    /// The member's identity fingerprint.
    pub fingerprint: [u8; 32],
    /// What the admin calls them. A hint for members who do not have them as
    /// a contact; a receiver who does uses its own name for them instead.
    pub name: String,
}

/// What a post carries.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PostContent {
    /// Text.
    Text(String),
    /// A file, by reference (D-032). Every member fetches the same blob.
    Attachment(Attachment),
}

/// The part of a group message that varies.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum GroupBody {
    /// The group's name and members, from its admin.
    State {
        /// Higher than every earlier state of this group.
        epoch: u64,
        /// The group's name.
        name: String,
        /// Every member, the admin included. A receiver missing from this
        /// list has been removed; an empty list means the group was closed.
        members: Vec<Member>,
    },
    /// A message to the group.
    Post {
        /// Shared by every copy.
        id: PostId,
        /// Who wrote it. The sender, unless the admin is forwarding it.
        author: [u8; 32],
        /// What it says.
        content: PostContent,
    },
    /// The sender left the group.
    Leave,
}

/// A group message: which group, and what.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct GroupMessage {
    /// The group.
    pub group: GroupId,
    /// The message.
    pub body: GroupBody,
}

impl GroupMessage {
    /// Encode for the ratchet.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&self.group);
        match &self.body {
            GroupBody::State {
                epoch,
                name,
                members,
            } => {
                w.u8(BODY_STATE)
                    .u64(*epoch)
                    .bytes16(name.as_bytes())
                    .u8(u8::try_from(members.len()).unwrap_or(u8::MAX));
                for m in members {
                    w.raw(&m.fingerprint).bytes16(m.name.as_bytes());
                }
            }
            GroupBody::Post {
                id,
                author,
                content,
            } => {
                w.u8(BODY_POST).raw(id).raw(author);
                match content {
                    PostContent::Text(t) => {
                        w.u8(POST_TEXT).bytes32(t.as_bytes());
                    }
                    PostContent::Attachment(a) => {
                        w.u8(POST_ATTACHMENT).bytes32(&a.encode());
                    }
                }
            }
            GroupBody::Leave => {
                w.u8(BODY_LEAVE);
            }
        }
        w.finish()
    }

    /// Decode, refusing anything over the limits or structurally wrong.
    pub fn decode(bytes: &[u8]) -> Result<GroupMessage> {
        let mut r = Reader::new(bytes);
        let group = r.array::<32>()?;
        let body = match r.u8()? {
            BODY_STATE => {
                let epoch = r.u64()?;
                let name = utf8(r.bytes16()?, MAX_NAME_LEN)?;
                let count = usize::from(r.u8()?);
                if count > MAX_MEMBERS {
                    return Err(ProtoError::Malformed);
                }
                let mut members = Vec::with_capacity(count);
                for _ in 0..count {
                    let fingerprint = r.array::<32>()?;
                    let name = utf8(r.bytes16()?, MAX_MEMBER_NAME_LEN)?;
                    if members
                        .iter()
                        .any(|m: &Member| m.fingerprint == fingerprint)
                    {
                        return Err(ProtoError::Malformed);
                    }
                    members.push(Member { fingerprint, name });
                }
                GroupBody::State {
                    epoch,
                    name,
                    members,
                }
            }
            BODY_POST => {
                let id = r.array::<16>()?;
                let author = r.array::<32>()?;
                let content = match r.u8()? {
                    POST_TEXT => {
                        PostContent::Text(utf8(r.bytes32_max(MAX_TEXT_LEN)?, MAX_TEXT_LEN)?)
                    }
                    POST_ATTACHMENT => {
                        PostContent::Attachment(Attachment::decode(r.bytes32_max(16 * 1024)?)?)
                    }
                    _ => return Err(ProtoError::Malformed),
                };
                GroupBody::Post {
                    id,
                    author,
                    content,
                }
            }
            BODY_LEAVE => GroupBody::Leave,
            _ => return Err(ProtoError::Malformed),
        };
        r.finish()?;
        Ok(GroupMessage { group, body })
    }
}

fn utf8(bytes: &[u8], max: usize) -> Result<String> {
    if bytes.len() > max {
        return Err(ProtoError::Malformed);
    }
    core::str::from_utf8(bytes)
        .map(String::from)
        .map_err(|_| ProtoError::Malformed)
}

/// Cut `s` to at most `max` bytes without splitting a character.
#[must_use]
pub fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn member(b: u8, name: &str) -> Member {
        Member {
            fingerprint: [b; 32],
            name: String::from(name),
        }
    }

    #[test]
    fn a_state_roundtrips() {
        let m = GroupMessage {
            group: [9; 32],
            body: GroupBody::State {
                epoch: 3,
                name: String::from("Trip ✈"),
                members: vec![member(1, "Ada"), member(2, "Bea"), member(3, "")],
            },
        };
        assert_eq!(GroupMessage::decode(&m.encode()).unwrap(), m);
    }

    #[test]
    fn posts_and_leaves_roundtrip() {
        use crate::attachment::AttachmentSecrets;
        let text = GroupMessage {
            group: [1; 32],
            body: GroupBody::Post {
                id: [4; 16],
                author: [5; 32],
                content: PostContent::Text(String::from("hello all")),
            },
        };
        assert_eq!(GroupMessage::decode(&text.encode()).unwrap(), text);

        let secrets = AttachmentSecrets::generate().unwrap();
        let a = Attachment::new(&secrets, 10, "a.txt", "text/plain", 0, 0, "").unwrap();
        let file = GroupMessage {
            group: [1; 32],
            body: GroupBody::Post {
                id: [6; 16],
                author: [5; 32],
                content: PostContent::Attachment(a),
            },
        };
        assert_eq!(GroupMessage::decode(&file.encode()).unwrap(), file);

        let leave = GroupMessage {
            group: [1; 32],
            body: GroupBody::Leave,
        };
        assert_eq!(GroupMessage::decode(&leave.encode()).unwrap(), leave);
    }

    #[test]
    fn too_many_members_or_a_repeated_one_is_refused() {
        let many = GroupMessage {
            group: [0; 32],
            body: GroupBody::State {
                epoch: 1,
                name: String::new(),
                members: (0..=MAX_MEMBERS as u8).map(|i| member(i, "")).collect(),
            },
        };
        assert!(GroupMessage::decode(&many.encode()).is_err());

        let twice = GroupMessage {
            group: [0; 32],
            body: GroupBody::State {
                epoch: 1,
                name: String::new(),
                members: vec![member(1, "a"), member(1, "b")],
            },
        };
        assert!(GroupMessage::decode(&twice.encode()).is_err());
    }

    #[test]
    fn trailing_bytes_and_unknown_bodies_are_refused() {
        let mut bytes = GroupMessage {
            group: [0; 32],
            body: GroupBody::Leave,
        }
        .encode();
        bytes.push(0);
        assert!(GroupMessage::decode(&bytes).is_err());
        let mut unknown = vec![0u8; 32];
        unknown.push(99);
        assert!(GroupMessage::decode(&unknown).is_err());
    }

    #[test]
    fn truncation_keeps_characters_whole() {
        assert_eq!(truncate("héllo", 2), "h");
        assert_eq!(truncate("abc", 10), "abc");
    }
}
