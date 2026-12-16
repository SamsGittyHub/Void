//! Profile pictures (D-042).
//!
//! A picture travels the way a file does: the platform seals and uploads it
//! (`crate::attachment`), and what goes through each contact's ratchet is the
//! reference — [`Content::Profile`] — on the same constant-rate schedule as a
//! message, never stored as one. Each end keeps the references it holds as
//! [`Kind::Profile`] records: its own, to send to a contact made later, and
//! each contact's, so the platform can show it.
//!
//! One upload serves every contact, so its blob is never deleted by whoever
//! fetches it first; the relay lets it expire with any other (seven days on
//! the development relay). A contact offline for longer than that keeps the
//! picture it had.

use super::{Attachment, ClientError, ClientResult, Content, Engine, Kind, Zeroize};
use void_proto::attachment::BlobId;

/// A stored reference: whose picture, then the attachment that holds it.
fn encode_record(owner: &[u8; 32], picture: &Attachment) -> Vec<u8> {
    let mut out = owner.to_vec();
    out.extend_from_slice(&picture.encode());
    out
}

fn decode_record(bytes: &[u8]) -> Option<([u8; 32], Attachment)> {
    let owner: [u8; 32] = bytes.get(..32)?.try_into().ok()?;
    let picture = Attachment::decode(&bytes[32..]).ok()?;
    Some((owner, picture))
}

impl Engine {
    /// Every profile picture this device knows, by whose it is — this user's
    /// own under [`Engine::fingerprint`].
    #[must_use]
    pub fn profile_pictures(&self) -> Vec<([u8; 32], Attachment)> {
        let Some(persisted) = &self.persisted else {
            return Vec::new();
        };
        persisted
            .store
            .list(Kind::Profile)
            .map(|records| {
                records
                    .iter()
                    .filter_map(|r| decode_record(&r.payload))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The picture whose blob is `blob`, if one is.
    #[must_use]
    pub fn profile_attachment(&self, blob: &BlobId) -> Option<Attachment> {
        self.profile_pictures()
            .into_iter()
            .map(|(_, picture)| picture)
            .find(|picture| picture.blob_id() == *blob)
    }

    /// Set this user's picture — already uploaded — or remove it with `None`,
    /// and tell every contact that can be messaged.
    pub fn set_profile_picture(
        &mut self,
        picture: Option<Attachment>,
        now: u64,
    ) -> ClientResult<()> {
        let me = self.fingerprint();
        self.keep_profile(&me, picture.as_ref())?;
        let contacts: Vec<[u8; 32]> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.contact.can_send())
            .map(|(fp, _)| *fp)
            .collect();
        for fingerprint in contacts {
            self.send_profile(&fingerprint, picture.clone(), now)?;
        }
        Ok(())
    }

    /// Send this user's picture, if there is one, to one contact — one just
    /// made, who has not had it.
    pub fn send_profile_picture_to(
        &mut self,
        fingerprint: &[u8; 32],
        now: u64,
    ) -> ClientResult<()> {
        let me = self.fingerprint();
        let mine = self
            .profile_pictures()
            .into_iter()
            .find(|(owner, _)| *owner == me)
            .map(|(_, picture)| picture);
        match mine {
            Some(picture) => self.send_profile(fingerprint, Some(picture), now),
            None => Ok(()),
        }
    }

    /// Contacts whose picture changed since this was last asked.
    pub fn take_profile_changes(&mut self) -> Vec<[u8; 32]> {
        core::mem::take(&mut self.profile_changes)
    }

    /// A contact sent their picture, or removed it.
    pub(super) fn receive_profile(&mut self, fingerprint: [u8; 32], picture: Option<Attachment>) {
        if self.keep_profile(&fingerprint, picture.as_ref()).is_ok() {
            self.profile_changes.push(fingerprint);
        }
    }

    /// Store `owner`'s picture in place of whatever was there, or remove it.
    /// Forget the picture `owner` sent, if any (D-047: a removed contact's).
    pub(super) fn forget_profile_picture(&mut self, owner: &[u8; 32]) {
        let _ = self.keep_profile(owner, None);
        self.profile_changes.push(*owner);
    }

    fn keep_profile(&mut self, owner: &[u8; 32], picture: Option<&Attachment>) -> ClientResult<()> {
        let Some(persisted) = self.persisted.as_mut() else {
            return Ok(());
        };
        let existing: Vec<u64> = persisted
            .store
            .list(Kind::Profile)
            .map_err(|_| ClientError::Storage)?
            .iter()
            .filter(|r| decode_record(&r.payload).is_some_and(|(o, _)| o == *owner))
            .map(|r| r.id)
            .collect();
        for id in existing {
            persisted
                .store
                .delete(id)
                .map_err(|_| ClientError::Storage)?;
        }
        if let Some(picture) = picture {
            persisted
                .store
                .insert(Kind::Profile, 0, &encode_record(owner, picture))
                .map_err(|_| ClientError::Storage)?;
        }
        persisted.store.flush().map_err(|_| ClientError::Storage)
    }

    /// Queue a picture to one contact. Not stored in the history: a new
    /// picture is not a thing the user said.
    fn send_profile(
        &mut self,
        fingerprint: &[u8; 32],
        picture: Option<Attachment>,
        _now: u64,
    ) -> ClientResult<()> {
        let clock = self.clock;
        let session = self
            .sessions
            .get_mut(fingerprint)
            .ok_or(ClientError::NoSuchContact)?;
        if !session.contact.can_send() {
            return Err(ClientError::ContactKeyChanged);
        }
        let mut plaintext = Content::Profile(picture).encode();
        let encrypted = session.established.ratchet.encrypt(&plaintext);
        plaintext.zeroize();
        let payload = encrypted.map_err(|_| ClientError::Protocol)?.encode();
        let deposit_key = super::send_key(&session.established, clock);
        self.persist_session(*fingerprint)?;
        let message_id = super::new_message_id()?;
        self.enqueue(
            *fingerprint,
            &deposit_key,
            &payload,
            message_id,
            None,
            false,
            None,
        )
    }
}
