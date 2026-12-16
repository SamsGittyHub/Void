//! Delivery and read receipts (D-051).
//!
//! Every one-to-one message carries a reference both ends compute from its
//! ratchet message (`void_proto::receipt`). The receiver answers a message
//! with a *delivered* receipt as soon as it is stored, and with a *read*
//! receipt once the user has had the conversation on screen — the latter only
//! when the user allows read receipts. Someone who turns them off also stops
//! seeing anyone else's, as in other messengers.
//!
//! Group messages get neither: a group post goes to each member separately,
//! and "read by 3 of 5" is a feature of its own, not a by-product of this.

use void_proto::content::Content;
use void_proto::receipt::{MessageRef, Receipt, ReceiptKind};
use void_store::db::Kind;
use void_store::model::{DeliveryState, Direction, StoredMessage};

use super::{ContactEvent, Engine};
use crate::ClientResult;

impl Engine {
    /// Remember to tell a contact that their message arrived.
    pub(super) fn note_delivered(&mut self, fingerprint: &[u8; 32], peer_ref: Option<MessageRef>) {
        let Some(r) = peer_ref else { return };
        if self.is_group(fingerprint) {
            return;
        }
        self.pending_delivered
            .entry(*fingerprint)
            .or_default()
            .push(r);
    }

    /// Send the delivered receipts that built up since the last tick.
    pub(super) fn send_delivered_receipts(&mut self) {
        if self.pending_delivered.is_empty() {
            return;
        }
        let pending = core::mem::take(&mut self.pending_delivered);
        for (fingerprint, refs) in pending {
            for receipt in Receipt::batches(ReceiptKind::Delivered, &refs) {
                // A contact removed meanwhile has no session: nothing to tell.
                let _ = self.send_control(&fingerprint, &Content::Receipt(receipt));
            }
        }
    }

    /// Mark everything received from `fingerprint` as read, and tell them if
    /// this user allows read receipts. Returns how many messages changed.
    ///
    /// The platform calls this when the conversation is on screen and the
    /// app is in front — and again as messages arrive while it stays there.
    pub fn mark_read(&mut self, fingerprint: &[u8; 32]) -> ClientResult<usize> {
        let refs = self.update_messages(fingerprint, |m| {
            (m.direction == Direction::Incoming && m.delivery == DeliveryState::Received)
                .then_some(DeliveryState::Read)
        });
        let changed = refs.len();
        let refs: Vec<MessageRef> = refs.into_iter().flatten().collect();
        if self.settings.read_receipts && !refs.is_empty() && !self.is_group(fingerprint) {
            for receipt in Receipt::batches(ReceiptKind::Read, &refs) {
                self.send_control(fingerprint, &Content::Receipt(receipt))?;
            }
        }
        Ok(changed)
    }

    /// Whether this user sends and sees read receipts.
    #[must_use]
    pub fn read_receipts(&self) -> bool {
        self.settings.read_receipts
    }

    /// Turn read receipts on or off. Delivered receipts are unaffected.
    pub fn set_read_receipts(&mut self, on: bool) {
        let mut settings = self.settings.clone();
        settings.read_receipts = on;
        self.set_settings(settings);
    }

    /// A contact's receipt: move the messages it names forward.
    pub(super) fn receive_receipt(&mut self, fingerprint: &[u8; 32], receipt: &Receipt) {
        if receipt.kind == ReceiptKind::Read && !self.settings.read_receipts {
            return;
        }
        let target = match receipt.kind {
            ReceiptKind::Delivered => DeliveryState::Collected,
            ReceiptKind::Read => DeliveryState::Read,
        };
        let changed = self.update_messages(fingerprint, |m| {
            if m.direction != Direction::Outgoing || m.group_post.is_some() {
                return None;
            }
            let r = m.peer_ref?;
            if !receipt.refs.contains(&r) {
                return None;
            }
            // Never backwards: a late "delivered" does not undo "read".
            let advances = !matches!(
                (m.delivery, target),
                (DeliveryState::Read, _) | (DeliveryState::Collected, DeliveryState::Collected)
            );
            advances.then_some(target)
        });
        if !changed.is_empty() {
            self.contact_events.push(ContactEvent::Changed {
                contact_fingerprint: *fingerprint,
            });
        }
    }

    /// Apply `next` to each stored message with `fingerprint`, writing back
    /// those it gives a new state. Returns the changed messages' references.
    fn update_messages(
        &mut self,
        fingerprint: &[u8; 32],
        next: impl Fn(&StoredMessage) -> Option<DeliveryState>,
    ) -> Vec<Option<MessageRef>> {
        let Some(persisted) = &mut self.persisted else {
            return Vec::new();
        };
        let Ok(records) = persisted.store.list(Kind::Message) else {
            return Vec::new();
        };
        let mut changed = Vec::new();
        for record in records {
            let Ok(mut msg) = StoredMessage::decode(&record.payload) else {
                continue;
            };
            if &msg.contact_fingerprint != fingerprint {
                continue;
            }
            if let Some(state) = next(&msg) {
                msg.delivery = state;
                if persisted.store.update(record.id, &msg.encode()).is_ok() {
                    changed.push(msg.peer_ref);
                }
            }
        }
        if !changed.is_empty() {
            let _ = persisted.store.flush();
        }
        changed
    }
}
