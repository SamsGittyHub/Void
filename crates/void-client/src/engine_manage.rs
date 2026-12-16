//! Managing contacts and this phone's protections (D-047): removing and
//! blocking contacts, the message-history setting, each conversation's
//! disappearing-message timer, the app PIN and its duress PIN, and the
//! passphrase-encrypted export and the import that restores from it.
//!
//! The core had most of the parts — `revoke_contact`, `RetentionPolicy`,
//! `DisappearingTimer`, `PinVerifier`, `void_store::export` — and nothing that
//! put them together or persisted what they needed. This is that.

use void_proto::content::Content;
use void_proto::identity::IdentitySeeds;
use void_proto::wire::{Reader, Writer};
use void_store::db::Kind;
use void_store::export::{self, ExportPayload};
use void_store::model::{Contact, DeliveryState, Direction, Settings, StoredMessage};
use void_store::retention::{self, DisappearingTimer, RetentionPolicy};
use void_store::vault::{PinOutcome, PinVerifier};

use super::{new_message_id, ContactEvent, Engine, SecurityMode};
use crate::transport::Transport;
use crate::{ClientError, ClientResult};

/// Someone this user blocked.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BlockedContact {
    /// Their fingerprint. A handshake from this identity is refused.
    pub fingerprint: [u8; 32],
    /// What they were called here when they were blocked, so the list of
    /// blocked people can say who is on it.
    pub name: String,
    /// Unix seconds.
    pub blocked_at: u64,
}

pub(super) fn encode_blocked(b: &BlockedContact) -> Vec<u8> {
    let mut w = Writer::new();
    w.raw(&b.fingerprint)
        .bytes16(b.name.as_bytes())
        .u64(b.blocked_at);
    w.finish()
}

pub(super) fn decode_blocked(bytes: &[u8]) -> Option<BlockedContact> {
    let mut r = Reader::new(bytes);
    let fingerprint = r.array::<32>().ok()?;
    let name = String::from_utf8(r.bytes16().ok()?.to_vec()).ok()?;
    let blocked_at = r.u64().ok()?;
    r.finish().ok()?;
    Some(BlockedContact {
        fingerprint,
        name,
        blocked_at,
    })
}

/// Argon2id cost for the PIN hashes. The database's own cost (64 MiB, three
/// passes, four lanes): the PIN is short, so the hash must be slow, and the
/// check runs once per unlock. Recorded with the hashes, so a later change
/// does not invalidate a PIN already set.
pub const PIN_PARAMS: void_crypto::argon2::Params = void_crypto::argon2::Params::DEFAULT;

impl Engine {
    // ---------------------------------------------------------------------
    // Removing and blocking (FR-ABUSE-02; App Store guideline 1.2)
    // ---------------------------------------------------------------------

    /// Remove a contact: their sessions, queues and anything still waiting
    /// to go to them, as [`Engine::revoke_contact`] — and, with
    /// `delete_history`, every message with them and the picture they sent.
    ///
    /// They are not told. Whatever they send afterwards goes to a mailbox
    /// nobody collects. A contact restored from a recovery file and not yet
    /// reconnected is removed the same way.
    pub fn remove_contact(
        &mut self,
        fingerprint: &[u8; 32],
        delete_history: bool,
    ) -> ClientResult<()> {
        let had_session = self.sessions.contains_key(fingerprint);
        let was_dormant = self.dormant.remove(fingerprint).is_some();
        if !had_session && !was_dormant {
            return Err(ClientError::NoSuchContact);
        }
        if had_session {
            self.revoke_contact(fingerprint)?;
        } else if let Some(persisted) = &mut self.persisted {
            if let Some(id) = persisted.contacts.remove(fingerprint) {
                let _ = persisted.store.delete(id);
                let _ = persisted.store.flush();
            }
        }
        // A call with them ends here, without a word to them: they are no
        // longer someone this phone answers.
        self.calls.remove(fingerprint);
        if delete_history {
            self.delete_history(fingerprint);
            self.forget_profile_picture(fingerprint);
        }
        Ok(())
    }

    /// Block a contact: remove them as [`Engine::remove_contact`] does, and
    /// refuse any handshake from their identity from now on — through an old
    /// invitation of ours they still hold, or a new one someone passes them.
    pub fn block_contact(
        &mut self,
        fingerprint: &[u8; 32],
        delete_history: bool,
        now: u64,
    ) -> ClientResult<()> {
        let name = self
            .sessions
            .get(fingerprint)
            .map(|s| s.contact.local_name.clone())
            .or_else(|| self.dormant.get(fingerprint).map(|c| c.local_name.clone()))
            .ok_or(ClientError::NoSuchContact)?;
        self.remove_contact(fingerprint, delete_history)?;
        let entry = BlockedContact {
            fingerprint: *fingerprint,
            name,
            blocked_at: now,
        };
        if let Some(persisted) = &mut self.persisted {
            let id = persisted
                .store
                .insert(Kind::Blocked, 0, &encode_blocked(&entry))
                .map_err(|_| ClientError::Storage)?;
            if let Some(old) = persisted.blocked.insert(*fingerprint, id) {
                let _ = persisted.store.delete(old);
            }
            persisted.store.flush().map_err(|_| ClientError::Storage)?;
        }
        self.blocked.insert(*fingerprint, entry);
        Ok(())
    }

    /// Stop blocking someone. They are not a contact again until one of you
    /// shares a new invitation.
    pub fn unblock_contact(&mut self, fingerprint: &[u8; 32]) -> ClientResult<()> {
        self.blocked
            .remove(fingerprint)
            .ok_or(ClientError::NoSuchContact)?;
        if let Some(persisted) = &mut self.persisted {
            if let Some(id) = persisted.blocked.remove(fingerprint) {
                let _ = persisted.store.delete(id);
            }
            persisted.store.flush().map_err(|_| ClientError::Storage)?;
        }
        Ok(())
    }

    /// Everyone this user blocked, longest-blocked first.
    #[must_use]
    pub fn blocked_contacts(&self) -> Vec<BlockedContact> {
        let mut list: Vec<BlockedContact> = self.blocked.values().cloned().collect();
        list.sort_by_key(|b| (b.blocked_at, b.fingerprint));
        list
    }

    /// Whether this identity is blocked.
    #[must_use]
    pub fn is_blocked(&self, fingerprint: &[u8; 32]) -> bool {
        self.blocked.contains_key(fingerprint)
    }

    /// Contacts restored from a recovery file that have not reconnected: the
    /// name, verification and timer they had are kept, and are theirs again
    /// once a new invitation, either way, makes a session with them.
    #[must_use]
    pub fn dormant_contacts(&self) -> Vec<&Contact> {
        self.dormant.values().collect()
    }

    /// Whether `fingerprint` is a restored contact still waiting to reconnect.
    #[must_use]
    pub fn is_dormant(&self, fingerprint: &[u8; 32]) -> bool {
        self.dormant.contains_key(fingerprint)
    }

    /// Delete every stored message in the conversation with `id` — a contact
    /// or a group.
    pub fn delete_history(&mut self, id: &[u8; 32]) {
        let Some(persisted) = &mut self.persisted else {
            return;
        };
        let Ok(records) = persisted.store.list(Kind::Message) else {
            return;
        };
        let doomed: Vec<u64> = records
            .iter()
            .filter(|r| {
                StoredMessage::decode(&r.payload).is_ok_and(|m| &m.contact_fingerprint == id)
            })
            .map(|r| r.id)
            .collect();
        for record in doomed {
            let _ = persisted.store.delete(record);
        }
        let _ = persisted.store.flush();
        self.contact_events.push(ContactEvent::HistoryChanged);
    }

    // ---------------------------------------------------------------------
    // How long messages are kept (FR-STOR-04, FR-MSG-09)
    // ---------------------------------------------------------------------

    /// Set how long this phone keeps messages.
    ///
    /// Shorter applies to what is already here: each message is kept no
    /// longer than the new period from when it was sent or arrived, so
    /// anything already older than that is deleted now — someone shortening
    /// it before a border crossing is protected at the border, not a day
    /// later. Longer does not bring back what was deleted, or extend what is
    /// already counting down. Returns how many messages now expire sooner.
    pub fn set_retention(&mut self, policy: RetentionPolicy, now: u64) -> ClientResult<usize> {
        let mut settings = self.settings.clone();
        settings.retention = policy;
        self.set_settings(settings);
        let Some(persisted) = &mut self.persisted else {
            return Ok(0);
        };
        let tightened = retention::tighten_existing(&mut *persisted.store, policy, now)
            .map_err(|_| ClientError::Storage)?;
        let swept = persisted
            .store
            .sweep_expired(now)
            .map_err(|_| ClientError::Storage)?;
        if swept > 0 {
            self.contact_events.push(ContactEvent::HistoryChanged);
        }
        Ok(tightened)
    }

    /// A conversation's disappearing-message timer.
    #[must_use]
    pub fn disappearing_timer(&self, fingerprint: &[u8; 32]) -> Option<DisappearingTimer> {
        self.sessions.get(fingerprint).map(|s| s.contact.timer)
    }

    /// Set a conversation's disappearing-message timer, for both people in
    /// it: the contact is told, and both phones keep new messages only that
    /// long — or the history setting, if that is shorter (FR-MSG-09). It
    /// applies to messages from now on; each side's history shows who set it.
    pub fn set_disappearing_timer(
        &mut self,
        fingerprint: &[u8; 32],
        timer: DisappearingTimer,
        now: u64,
    ) -> ClientResult<()> {
        let session = self
            .sessions
            .get_mut(fingerprint)
            .ok_or(ClientError::NoSuchContact)?;
        if !session.contact.can_send() {
            return Err(ClientError::ContactKeyChanged);
        }
        session.contact.timer = timer;
        self.persist_session(*fingerprint)?;
        self.send_control(fingerprint, &Content::Timer(timer.to_byte()))?;
        self.store_conversation_notice(fingerprint, &timer_notice("You", timer), now);
        Ok(())
    }

    /// The contact set the timer. A code this version does not know is
    /// ignored rather than read as "off": quietly keeping messages longer than
    /// the other person asked for is the wrong way to fail.
    pub(super) fn receive_timer(&mut self, fingerprint: &[u8; 32], code: u8, now: u64) {
        let Some(timer) = DisappearingTimer::from_byte(code) else {
            return;
        };
        let Some(session) = self.sessions.get_mut(fingerprint) else {
            return;
        };
        if session.contact.timer == timer {
            return;
        }
        session.contact.timer = timer;
        let name = session.contact.local_name.clone();
        if self.persist_session(*fingerprint).is_err() {
            return;
        }
        let who = if name.is_empty() {
            "Your contact"
        } else {
            name.as_str()
        };
        self.store_conversation_notice(fingerprint, &timer_notice(who, timer), now);
        self.contact_events.push(ContactEvent::Changed {
            contact_fingerprint: *fingerprint,
        });
    }

    /// Send something that is not a message — a confirmation, a timer — on
    /// the session this side sends on. Never stored as a message.
    pub(super) fn send_control(
        &mut self,
        fingerprint: &[u8; 32],
        content: &Content,
    ) -> ClientResult<()> {
        let now = self.clock;
        let session = self
            .sessions
            .get_mut(fingerprint)
            .ok_or(ClientError::NoSuchContact)?;
        let payload = session
            .established
            .ratchet
            .encrypt(&content.encode())
            .map_err(|_| ClientError::Protocol)?
            .encode();
        let deposit_key = super::send_key(&session.established, now);
        self.persist_session(*fingerprint)?;
        let message_id = new_message_id()?;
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

    /// A line in a one-to-one conversation's history about the conversation
    /// itself, kept as long as its messages are.
    fn store_conversation_notice(&mut self, fingerprint: &[u8; 32], text: &str, now: u64) {
        if self.persisted.is_none() {
            return;
        }
        let expiry = self.message_expiry(fingerprint, now);
        let mut msg = self.stored_message(*fingerprint, text, Direction::Incoming, now);
        msg.notice = true;
        msg.delivery = DeliveryState::Received;
        let payload = msg.encode();
        if let Some(persisted) = self.persisted.as_mut() {
            let _ = persisted.store.insert(Kind::Message, expiry, &payload);
            let _ = persisted.store.flush();
        }
    }

    // ---------------------------------------------------------------------
    // The app PIN and the duress PIN (FR-STOR-02, D-017)
    // ---------------------------------------------------------------------

    /// Set the PIN the app asks for when it opens or returns, and optionally
    /// a duress PIN: entered at that prompt, it destroys everything (D-017).
    ///
    /// Only Argon2id hashes are kept, in the encrypted database, never the
    /// PINs. Replaces any PIN already set.
    pub fn set_pin(&mut self, unlock: &[u8], duress: Option<&[u8]>) -> ClientResult<()> {
        let salt = void_crypto::rand::bytes16().map_err(|_| ClientError::Entropy)?;
        let verifier =
            PinVerifier::new(unlock, duress, &salt, PIN_PARAMS).map_err(|e| match e {
                void_store::StoreError::InvalidConfiguration => ClientError::Protocol,
                _ => ClientError::Storage,
            })?;
        if let Some(persisted) = &mut self.persisted {
            let payload = verifier.encode();
            match persisted.pin {
                Some(id) => persisted
                    .store
                    .update(id, &payload)
                    .map_err(|_| ClientError::Storage)?,
                None => {
                    let id = persisted
                        .store
                        .insert(Kind::Pin, 0, &payload)
                        .map_err(|_| ClientError::Storage)?;
                    persisted.pin = Some(id);
                }
            }
            persisted.store.flush().map_err(|_| ClientError::Storage)?;
        }
        let mut settings = self.settings.clone();
        settings.duress_pin_configured = duress.is_some();
        self.pin = Some(verifier);
        self.set_settings(settings);
        Ok(())
    }

    /// Turn the PIN off, and with it the duress PIN.
    pub fn clear_pin(&mut self) -> ClientResult<()> {
        if let Some(persisted) = &mut self.persisted {
            if let Some(id) = persisted.pin.take() {
                let _ = persisted.store.delete(id);
            }
            persisted.store.flush().map_err(|_| ClientError::Storage)?;
        }
        self.pin = None;
        let mut settings = self.settings.clone();
        settings.duress_pin_configured = false;
        self.set_settings(settings);
        Ok(())
    }

    /// Whether the app asks for a PIN.
    #[must_use]
    pub fn has_pin(&self) -> bool {
        self.pin.is_some()
    }

    /// Whether a duress PIN is set. For the settings screen only.
    #[must_use]
    pub fn has_duress_pin(&self) -> bool {
        self.pin.as_ref().is_some_and(PinVerifier::has_duress_pin)
    }

    /// The stored PIN hashes, encoded, so a caller can check a PIN without
    /// holding the engine for the second that takes.
    #[must_use]
    pub fn pin_verifier_bytes(&self) -> Option<Vec<u8>> {
        self.pin.as_ref().map(PinVerifier::encode)
    }

    /// Classify a PIN entered at the lock screen. Takes the same time whatever
    /// it turns out to be (`PinVerifier::check`). With no PIN set, nothing
    /// unlocks by PIN.
    pub fn check_pin(&self, pin: &[u8]) -> ClientResult<PinOutcome> {
        match &self.pin {
            Some(v) => v.check(pin).map_err(|_| ClientError::Storage),
            None => Ok(PinOutcome::Wrong),
        }
    }

    // ---------------------------------------------------------------------
    // The recovery file (FR-REC-01 … FR-REC-04)
    // ---------------------------------------------------------------------

    /// A passphrase-encrypted copy of this identity, its contacts and
    /// settings — and, with `include_messages`, its message history
    /// (`void_store::export`: Argon2id at 256 MiB, XChaCha20-Poly1305).
    ///
    /// It carries no session: a ratchet restored from a file would be behind
    /// the one still in use and would reuse its keys. A phone restored from it
    /// has the same identity — the same security code, so verifications hold
    /// — and reconnects with each contact through a new invitation.
    pub fn export_archive(
        &self,
        passphrase: &[u8],
        include_messages: bool,
    ) -> ClientResult<Vec<u8>> {
        let payload = self.export_payload(include_messages)?;
        export::create(&payload, passphrase).map_err(|_| ClientError::Storage)
    }

    /// What [`Engine::export_archive`] seals, unsealed — for a caller that
    /// runs the slow key derivation without holding the engine.
    pub fn export_payload(&self, include_messages: bool) -> ClientResult<ExportPayload> {
        let persisted = self.persisted.as_ref().ok_or(ClientError::Storage)?;
        let records = persisted
            .store
            .list(Kind::Identity)
            .map_err(|_| ClientError::Storage)?;
        let seeds = IdentitySeeds::decode(&records.first().ok_or(ClientError::Storage)?.payload)
            .map_err(|_| ClientError::Storage)?;
        let mut contacts: Vec<Vec<u8>> =
            self.sessions.values().map(|s| s.contact.encode()).collect();
        contacts.extend(self.dormant.values().map(Contact::encode));
        let messages = if include_messages {
            persisted
                .store
                .list(Kind::Message)
                .map_err(|_| ClientError::Storage)?
                .into_iter()
                .map(|r| r.payload.clone())
                .collect()
        } else {
            Vec::new()
        };
        let mut settings = self.settings.clone();
        // A PIN is this phone's, and its hashes are not in the file; a duress
        // PIN restored as "configured" without one would be a lie.
        settings.duress_pin_configured = false;
        Ok(ExportPayload {
            ed_seed: seeds.ed_seed,
            mldsa_seed: seeds.mldsa_seed,
            x_seed: seeds.x_seed,
            contacts,
            messages,
            settings: settings.encode(),
        })
    }

    /// Start an engine from a recovery file, into an empty store.
    ///
    /// The identity is the one exported; contacts come back dormant (see
    /// [`Engine::dormant_contacts`]) and history as it was. A wrong
    /// passphrase and a damaged file are one error, as for every decryption.
    pub fn import_archive(
        archive: &[u8],
        passphrase: &[u8],
        store: Box<dyn void_store::db::Store>,
        transport: Box<dyn Transport>,
        mode: SecurityMode,
        now_ms: u64,
    ) -> ClientResult<Engine> {
        let payload = export::open(archive, passphrase).map_err(|_| ClientError::BadPassphrase)?;
        let seeds = IdentitySeeds {
            ed_seed: payload.ed_seed,
            mldsa_seed: payload.mldsa_seed,
            x_seed: payload.x_seed,
        };
        let identity = seeds.identity();
        let settings = Settings::decode(&payload.settings).unwrap_or_default();
        let mut engine =
            Engine::new_persisted(identity, &seeds, settings, transport, mode, now_ms, store)?;
        let me = engine.fingerprint();
        let now = now_ms / 1000;
        for bytes in &payload.contacts {
            let Ok(contact) = Contact::decode(bytes) else {
                continue;
            };
            let fp = contact.fingerprint();
            if fp == me {
                continue;
            }
            if let Some(persisted) = &mut engine.persisted {
                if let Ok(id) = persisted.store.insert(Kind::Contact, 0, &contact.encode()) {
                    persisted.contacts.insert(fp, id);
                }
            }
            engine.dormant.insert(fp, contact);
        }
        if let Some(persisted) = &mut engine.persisted {
            let policy = engine.settings.retention;
            for bytes in &payload.messages {
                let Ok(message) = StoredMessage::decode(bytes) else {
                    continue;
                };
                // Kept as long as the history setting allows from when it was
                // sent, not from now: restoring must not make old messages
                // last longer than they would have on the old phone.
                let expiry = match policy.seconds() {
                    Some(s) => message.timestamp.saturating_add(s),
                    None => 0,
                };
                if expiry != 0 && expiry <= now {
                    continue;
                }
                let _ = persisted.store.insert(Kind::Message, expiry, bytes);
            }
            persisted.store.flush().map_err(|_| ClientError::Storage)?;
        }
        Ok(engine)
    }
}

fn timer_notice(who: &str, timer: DisappearingTimer) -> String {
    match timer {
        DisappearingTimer::Off => format!("{who} turned off disappearing messages."),
        other => format!("{who} set disappearing messages to {}.", other.label()),
    }
}
