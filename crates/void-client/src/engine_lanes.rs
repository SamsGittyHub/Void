//! The engine's side of collecting over lanes, of the day's mailboxes, and of
//! cover deposits (D-048).
//!
//! - **A lane per mailbox.** Every queue this engine reads — each contact's
//!   mailbox for the day, a standby's, an invitation's, an opened invitation's,
//!   and this device's own cover mailboxes — is collected over a lane of its
//!   own (`crate::lanes`), polled at random intervals independent of every
//!   other lane's.
//! - **A mailbox per day.** A conversation's mailbox is derived from its
//!   queue secret and the UTC day (`QueueSecret::for_epoch`), so it changes at
//!   midnight with no message exchanged. Yesterday's stays polled until an hour
//!   past midnight (clock skew), and after an absence every day since a
//!   contact's mailboxes were last emptied is collected once, a few at a time.
//! - **Cover that looks like a deposit.** A send slot with nothing to send
//!   deposits a sealed dummy record into one of [`COVER_MAILBOXES`] mailboxes
//!   of this device's own, which it collects back like any other, instead of
//!   sending a frame the relay knows is padding.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use void_crypto::rand;
use void_proto::envelope::{self, Deposit};
use void_proto::queue::{epoch_of, QueueId, QueueSecret, EPOCH_SECONDS};
use void_proto::record::Record;
use void_proto::wire::{Reader, Writer};
use void_relay::protocol::{record_digest, Frame, FrameType, NO_ACK};
use void_store::db::Kind;

use super::{send_key, ClientError, ClientResult, Engine, ReceivedMessage, TickOutcome};
use crate::lanes::{self, LaneOpener, Polled};

/// How many cover mailboxes this device deposits into each day. Every idle
/// send slot — up to one a second — goes to one of them, chosen at random, so
/// each takes about 900 an hour at most: under the relay's per-mailbox limit
/// ([`void_proto::queue::DEFAULT_DEPOSIT_RATE_PER_HOUR`], 1,200).
pub const COVER_MAILBOXES: u32 = 4;

/// Clock skew tolerated around midnight: a contact whose clock is up to this
/// far off deposits into the neighbouring day's mailbox, so that one is
/// polled too, this long either side of the change.
pub const EPOCH_SKEW_SECONDS: u64 = 60 * 60;

/// How many past days' mailboxes are caught up on at once after an absence.
const MAX_CATCHUP_LANES: usize = 6;

/// The relay keeps a record at most this many days (`DEFAULT_TTL_SECONDS`):
/// no mailbox older than this can hold anything.
const OLDEST_EPOCH_BACK: u64 = 15;

/// Uniform random wait before the next poll of a lane, in milliseconds.
const CONTACT_POLL_MS: (u64, u64) = (2_000, 12_000);
/// Invitations poll faster: adding a contact is two people waiting.
const INVITE_POLL_MS: (u64, u64) = (500, 4_000);
/// Cover mailboxes only need emptying.
const COVER_POLL_MS: (u64, u64) = (3_000, 15_000);
/// A new lane's first poll comes at a random point this soon, so lanes made
/// together — at launch, at midnight — are not polled together.
const FIRST_POLL_SPREAD_MS: u64 = 10_000;
/// A failed lane waits this long, doubled per failure up to the cap.
const FAILURE_BACKOFF_MS: (u64, u64) = (2_000, 60_000);
/// The relay honours a challenge for 60 seconds; one older than this is not
/// risked.
const CHALLENGE_FRESH_MS: u64 = 45_000;
/// Most records drained from one lane in one tick, inline.
const INLINE_DRAIN: usize = 64;
/// After a queue's last record, the poll that acknowledges it comes this
/// soon.
const ACK_SOON_MS: (u64, u64) = (300, 1_500);

/// Whose records a lane's queue holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum LaneOwner {
    /// A contact's mailbox for `epoch`, on their primary session or standby.
    Contact {
        fingerprint: [u8; 32],
        standby: bool,
        epoch: u64,
    },
    /// One of our invitations' intro queue.
    Invite(QueueId),
    /// An opened invitation's parked body.
    Fetch(QueueId),
    /// One of this device's cover mailboxes.
    Cover { epoch: u64, index: u32 },
}

/// One lane: its queue, whose it is, and where its collection stands.
pub(super) struct Lane {
    queue: QueueSecret,
    owner: LaneOwner,
    next_poll_ms: u64,
    /// The record received last, acknowledged by the next poll (D-037).
    ack: [u8; 32],
    /// A challenge in hand, and when it was handed out.
    challenge: Option<([u8; 32], u64)>,
    /// A poll is with the lane's thread.
    busy: bool,
    worker: Option<lanes::Worker>,
    failures: u32,
    /// Unix seconds this lane last found its queue empty.
    emptied_at: Option<u64>,
}

/// What collection must remember across restarts (`Kind::Mailboxes`).
#[derive(Clone, Default)]
pub(super) struct Mailboxes {
    /// Seed of this device's cover mailboxes. Random, never sent.
    pub(super) cover_seed: [u8; 32],
    /// Per contact: the oldest day whose mailbox may still hold something —
    /// every day before it has been emptied.
    pub(super) collect_from: BTreeMap<[u8; 32], u64>,
}

impl Mailboxes {
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&self.cover_seed).u32(self.collect_from.len() as u32);
        for (fp, epoch) in &self.collect_from {
            w.raw(fp).u64(*epoch);
        }
        w.finish()
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<Mailboxes> {
        let mut r = Reader::new(bytes);
        let cover_seed = r.array::<32>().ok()?;
        let n = r.u32().ok()? as usize;
        if n > 100_000 {
            return None;
        }
        let mut collect_from = BTreeMap::new();
        for _ in 0..n {
            let fp = r.array::<32>().ok()?;
            collect_from.insert(fp, r.u64().ok()?);
        }
        r.finish().ok()?;
        Some(Mailboxes {
            cover_seed,
            collect_from,
        })
    }
}

fn between(range: (u64, u64)) -> u64 {
    range.0 + rand::below(range.1 - range.0 + 1).unwrap_or(0)
}

fn epoch_start(epoch: u64) -> u64 {
    epoch.saturating_mul(EPOCH_SECONDS)
}

impl Engine {
    /// Collect over isolated circuits: from now on each lane opens its own
    /// stream with `opener` and runs on a thread of its own. `None` returns
    /// to collecting on the engine's own transport, in the tick.
    pub fn set_lane_opener(&mut self, opener: Option<Arc<dyn LaneOpener>>) {
        self.lane_opener = opener;
        self.reset_lanes();
    }

    /// Forget every lane's stream and in-flight poll — for a phone back from
    /// the background, whose circuits iOS cut. Each lane opens a new one when
    /// next polled; its place in the queue (the acknowledgement) is kept.
    pub fn reset_lanes(&mut self) {
        for lane in self.lanes.values_mut() {
            lane.worker = None;
            lane.busy = false;
            lane.challenge = None;
        }
    }

    /// How many lanes are open, for tests and diagnostics.
    #[must_use]
    pub fn lane_count(&self) -> usize {
        self.lanes.len()
    }

    /// The queue ids this engine is collecting, for tests: what a relay sees,
    /// one per lane.
    #[doc(hidden)]
    #[must_use]
    pub fn collected_queue_ids(&self) -> Vec<QueueId> {
        self.lanes.keys().copied().collect()
    }

    pub(super) fn ensure_cover_seed(&mut self) -> ClientResult<()> {
        if self.mailboxes.cover_seed != [0u8; 32] {
            return Ok(());
        }
        self.mailboxes.cover_seed = rand::bytes32().map_err(|_| ClientError::Entropy)?;
        self.save_mailboxes();
        Ok(())
    }

    pub(super) fn save_mailboxes(&mut self) {
        let payload = self.mailboxes.encode();
        let Some(persisted) = &mut self.persisted else {
            return;
        };
        let _ = match persisted.mailboxes {
            Some(id) => persisted.store.update(id, &payload),
            None => persisted
                .store
                .insert(Kind::Mailboxes, 0, &payload)
                .map(|id| persisted.mailboxes = Some(id)),
        };
        let _ = persisted.store.flush();
    }

    /// A new session starts with nothing in any mailbox before today.
    pub(super) fn mailboxes_start(&mut self, fingerprint: [u8; 32]) {
        let today = epoch_of(self.clock);
        self.mailboxes.collect_from.insert(fingerprint, today);
        self.save_mailboxes();
    }

    /// Every queue this engine should be collecting at `now`, with its owner.
    fn wanted_lanes(&self, now: u64) -> Vec<(QueueSecret, LaneOwner)> {
        let today = epoch_of(now);
        let near_tomorrow = now + EPOCH_SKEW_SECONDS >= epoch_start(today + 1);
        let floor = today.saturating_sub(OLDEST_EPOCH_BACK);
        let mut wanted = Vec::new();
        let mut catch_up: Vec<(u64, QueueSecret, LaneOwner)> = Vec::new();
        for (fp, session) in &self.sessions {
            let base = &session.established.recv_queue;
            // A contact whose days were never recorded (a session from before
            // D-048) is read from yesterday on.
            let from = self
                .mailboxes
                .collect_from
                .get(fp)
                .copied()
                .unwrap_or(today.saturating_sub(1))
                .max(floor)
                .min(today);
            for epoch in from..=today {
                let owner = LaneOwner::Contact {
                    fingerprint: *fp,
                    standby: false,
                    epoch,
                };
                if epoch + 1 >= today {
                    wanted.push((base.for_epoch(epoch), owner));
                } else {
                    catch_up.push((epoch, base.for_epoch(epoch), owner));
                }
            }
            if near_tomorrow {
                wanted.push((
                    base.for_epoch(today + 1),
                    LaneOwner::Contact {
                        fingerprint: *fp,
                        standby: false,
                        epoch: today + 1,
                    },
                ));
            }
            if let Some(standby) = &session.standby {
                let base = &standby.established.recv_queue;
                let mut days = vec![today.saturating_sub(1), today];
                if near_tomorrow {
                    days.push(today + 1);
                }
                for epoch in days {
                    wanted.push((
                        base.for_epoch(epoch),
                        LaneOwner::Contact {
                            fingerprint: *fp,
                            standby: true,
                            epoch,
                        },
                    ));
                }
            }
        }
        // The oldest days first, a few at a time.
        catch_up.sort_by_key(|(epoch, _, _)| *epoch);
        wanted.extend(
            catch_up
                .into_iter()
                .take(MAX_CATCHUP_LANES)
                .map(|(_, q, o)| (q, o)),
        );
        for (id, invite) in &self.pending_invites {
            wanted.push((invite.intro_queue.clone(), LaneOwner::Invite(*id)));
        }
        for (id, fetch) in &self.fetches {
            if let (None, Some(short)) = (&fetch.body, &fetch.short) {
                wanted.push((short.drop_queue(), LaneOwner::Fetch(*id)));
            }
        }
        if self.mailboxes.cover_seed != [0u8; 32] {
            let seed = self.mailboxes.cover_seed;
            for index in 0..COVER_MAILBOXES {
                wanted.push((
                    QueueSecret::cover(&seed, today, index),
                    LaneOwner::Cover {
                        epoch: today,
                        index,
                    },
                ));
                // Yesterday's, until emptied once this run: whatever was
                // deposited into them before the app last closed.
                if !self
                    .covers_emptied
                    .contains(&(today.saturating_sub(1), index))
                {
                    wanted.push((
                        QueueSecret::cover(&seed, today.saturating_sub(1), index),
                        LaneOwner::Cover {
                            epoch: today.saturating_sub(1),
                            index,
                        },
                    ));
                }
            }
        }
        wanted
    }

    /// Open a lane for every queue wanted and close the rest.
    fn reconcile_lanes(&mut self, now_ms: u64) {
        let now = now_ms / 1000;
        let wanted = self.wanted_lanes(now);
        let ids: BTreeSet<QueueId> = wanted.iter().map(|(q, _)| q.queue_id()).collect();
        self.lanes.retain(|id, _| ids.contains(id));
        for (queue, owner) in wanted {
            let id = queue.queue_id();
            if let Some(lane) = self.lanes.get_mut(&id) {
                // A primary and a standby can change places (D-038); the lane
                // stays, under its queue's new role.
                lane.owner = owner;
                continue;
            }
            // An opened invitation and a past day's mailbox are collected at
            // once: the user is waiting, or the record has been waiting.
            let first = match owner {
                LaneOwner::Fetch(_) => 0,
                LaneOwner::Contact { epoch, .. } if epoch + 1 < epoch_of(now) => 0,
                _ => rand::below(FIRST_POLL_SPREAD_MS).unwrap_or(0),
            };
            self.lanes.insert(
                id,
                Lane {
                    queue,
                    owner,
                    next_poll_ms: now_ms + first,
                    ack: NO_ACK,
                    challenge: None,
                    busy: false,
                    worker: None,
                    failures: 0,
                    emptied_at: None,
                },
            );
        }
    }

    /// Run the lanes for this tick: take in what their threads found, and
    /// send out the polls that are due. Returns the messages that arrived and,
    /// collecting inline, whether the transport failed.
    pub(super) fn run_lanes(&mut self, now_ms: u64) -> (Vec<ReceivedMessage>, Option<ClientError>) {
        self.reconcile_lanes(now_ms);
        let mut received = Vec::new();
        while let Ok(report) = self.lane_reports.1.try_recv() {
            if let Some(lane) = self.lanes.get_mut(&report.id) {
                lane.busy = false;
            }
            self.lane_polled(report.id, report.polled, now_ms, &mut received);
        }
        let due: Vec<QueueId> = self
            .lanes
            .iter()
            .filter(|(_, l)| !l.busy && l.next_poll_ms <= now_ms)
            .map(|(id, _)| *id)
            .collect();
        let mut error = None;
        for id in due {
            match self.lane_opener.clone() {
                Some(opener) => self.poll_on_thread(id, opener, now_ms),
                None => {
                    if let Err(e) = self.poll_inline(id, now_ms, &mut received) {
                        error = Some(e);
                        break;
                    }
                }
            }
        }
        (received, error)
    }

    fn poll_on_thread(&mut self, id: QueueId, opener: Arc<dyn LaneOpener>, now_ms: u64) {
        let reports = self.lane_reports.0.clone();
        let Some(lane) = self.lanes.get_mut(&id) else {
            return;
        };
        if lane.worker.is_none() {
            lane.worker = lanes::Worker::spawn(id, opener, reports).ok();
        }
        let challenge = lane
            .challenge
            .take()
            .filter(|(_, at)| now_ms.saturating_sub(*at) < CHALLENGE_FRESH_MS)
            .map(|(c, _)| c);
        let sent = lane
            .worker
            .as_ref()
            .is_some_and(|w| w.poll(lane.queue.clone(), challenge, lane.ack));
        if sent {
            lane.busy = true;
        } else {
            lane.worker = None;
            lane.next_poll_ms = now_ms + FAILURE_BACKOFF_MS.0;
        }
    }

    fn poll_inline(
        &mut self,
        id: QueueId,
        now_ms: u64,
        received: &mut Vec<ReceivedMessage>,
    ) -> ClientResult<()> {
        for _ in 0..INLINE_DRAIN {
            let Some(lane) = self.lanes.get_mut(&id) else {
                return Ok(());
            };
            let challenge = lane
                .challenge
                .take()
                .filter(|(_, at)| now_ms.saturating_sub(*at) < CHALLENGE_FRESH_MS)
                .map(|(c, _)| c);
            let queue = lane.queue.clone();
            let ack = lane.ack;
            let polled = match lanes::poll(&mut *self.transport, &queue, challenge, ack) {
                Ok(p) => p,
                Err(e) => {
                    self.lane_polled(id, Polled::Failed, now_ms, received);
                    return Err(e);
                }
            };
            // Inline, a queue is read to the end, the last record's
            // acknowledgement included.
            let more = matches!(polled, Polled::Delivered { .. });
            self.lane_polled(id, polled, now_ms, received);
            if !more {
                break;
            }
        }
        Ok(())
    }

    /// Act on one poll's result.
    fn lane_polled(
        &mut self,
        id: QueueId,
        polled: Polled,
        now_ms: u64,
        received: &mut Vec<ReceivedMessage>,
    ) {
        let now = now_ms / 1000;
        let Some(lane) = self.lanes.get(&id) else {
            return;
        };
        let owner = lane.owner;
        let queue = lane.queue.clone();
        let interval = match owner {
            LaneOwner::Contact { .. } => CONTACT_POLL_MS,
            LaneOwner::Invite(_) | LaneOwner::Fetch(_) => INVITE_POLL_MS,
            LaneOwner::Cover { .. } => COVER_POLL_MS,
        };
        match polled {
            Polled::Delivered {
                sealed,
                remaining,
                next_challenge,
            } => {
                let digest = record_digest(&sealed);
                // Delivered twice — the acknowledgement for it was lost — or
                // deposited twice: acknowledge it again, process it once.
                if !self.seen_records.contains(&digest) {
                    let deposit = Deposit {
                        queue_id: id,
                        sealed,
                    };
                    match owner {
                        LaneOwner::Contact {
                            fingerprint, epoch, ..
                        } => {
                            if let Ok(Some(message)) = self.receive_contact_deposit(
                                &fingerprint,
                                epoch,
                                &queue,
                                &deposit,
                                now_ms,
                            ) {
                                received.push(message);
                            }
                        }
                        LaneOwner::Invite(invite) => {
                            self.receive_invite_deposit(&invite, &deposit, now)
                        }
                        LaneOwner::Fetch(fetch) => {
                            self.receive_fetch_deposit(&fetch, &queue, &deposit, now)
                        }
                        // A sealed dummy: collected so the relay sees it
                        // collected, like any record, and then dropped.
                        LaneOwner::Cover { .. } => {}
                    }
                    self.seen_records.insert(digest);
                    if !matches!(owner, LaneOwner::Cover { .. }) {
                        self.collected_this_tick = true;
                    }
                    // On disk before the relay is told it may forget it.
                    self.flush_inbox();
                }
                if let Some(lane) = self.lanes.get_mut(&id) {
                    lane.ack = digest;
                    lane.failures = 0;
                    lane.challenge = next_challenge.map(|c| (c, now_ms));
                    // More waiting: at once. The last one: soon, so the relay is
                    // told it arrived and deletes it, rather than holding it
                    // until the lane's next turn.
                    lane.next_poll_ms = if remaining > 0 {
                        now_ms
                    } else {
                        now_ms + between(ACK_SOON_MS)
                    };
                }
            }
            Polled::Empty { next_challenge } => {
                if let Some(lane) = self.lanes.get_mut(&id) {
                    lane.ack = NO_ACK;
                    lane.failures = 0;
                    lane.challenge = next_challenge.map(|c| (c, now_ms));
                    lane.emptied_at = Some(now);
                    lane.next_poll_ms = now_ms + between(interval);
                }
                self.lane_emptied(owner, now);
            }
            Polled::Refused => {
                if let Some(lane) = self.lanes.get_mut(&id) {
                    lane.challenge = None;
                    lane.next_poll_ms = now_ms + between(interval);
                }
            }
            Polled::Failed => {
                if let Some(lane) = self.lanes.get_mut(&id) {
                    lane.challenge = None;
                    lane.worker = None;
                    lane.failures = lane.failures.saturating_add(1);
                    let backoff = FAILURE_BACKOFF_MS
                        .0
                        .saturating_mul(1 << lane.failures.min(5))
                        .min(FAILURE_BACKOFF_MS.1);
                    lane.next_poll_ms = now_ms + backoff + between((0, 1_000));
                }
            }
        }
    }

    /// A lane found its queue empty. For a past day's mailbox, past the skew,
    /// that day is done; for a retiring standby, this may be the collection
    /// it was waiting for (D-038).
    fn lane_emptied(&mut self, owner: LaneOwner, now: u64) {
        match owner {
            LaneOwner::Contact {
                fingerprint,
                standby: false,
                epoch,
            } if now >= epoch_start(epoch + 1) + EPOCH_SKEW_SECONDS => {
                self.epochs_emptied.insert((fingerprint, epoch));
                let today = epoch_of(now);
                let mut from = self
                    .mailboxes
                    .collect_from
                    .get(&fingerprint)
                    .copied()
                    .unwrap_or(today.saturating_sub(1))
                    .max(today.saturating_sub(OLDEST_EPOCH_BACK));
                let before = from;
                while from < today && self.epochs_emptied.remove(&(fingerprint, from)) {
                    from += 1;
                }
                if from != before {
                    self.mailboxes.collect_from.insert(fingerprint, from);
                    self.save_mailboxes();
                }
            }
            LaneOwner::Contact {
                fingerprint,
                standby: true,
                ..
            } => {
                let retire_at = self
                    .sessions
                    .get(&fingerprint)
                    .and_then(|s| s.standby.as_ref())
                    .and_then(|b| b.retire_at);
                let Some(decided) = retire_at else {
                    return;
                };
                // Every one of its mailboxes emptied since the decision.
                let all = self.lanes.values().all(|l| match l.owner {
                    LaneOwner::Contact {
                        fingerprint: f,
                        standby: true,
                        ..
                    } if f == fingerprint => l.emptied_at.is_some_and(|t| t > decided),
                    _ => true,
                });
                if all {
                    self.drop_retired_standby(&fingerprint);
                }
            }
            LaneOwner::Cover { epoch, index } if epoch < epoch_of(now) => {
                self.covers_emptied.insert((epoch, index));
            }
            _ => {}
        }
    }

    /// The deposit for a send slot with nothing to send (D-048): a sealed
    /// dummy record into one of this device's own cover mailboxes, which the
    /// relay stores and this device collects like any other. Same frame type,
    /// same size and the same sealing as a real deposit.
    pub(super) fn send_cover(&mut self, now_ms: u64) -> ClientResult<TickOutcome> {
        self.ensure_cover_seed()?;
        let index =
            rand::below(u64::from(COVER_MAILBOXES)).map_err(|_| ClientError::Entropy)? as u32;
        let queue = QueueSecret::cover(&self.mailboxes.cover_seed, epoch_of(now_ms / 1000), index);
        let record = Record::dummy().map_err(|_| ClientError::Protocol)?;
        let deposit =
            envelope::seal(&queue.deposit_key(), &record).map_err(|_| ClientError::Protocol)?;
        // D-052: some cover carries a wake hint as a real message or call
        // would, so a hint does not mark a deposit as real. Cover mailboxes
        // are never registered for push, so nothing is woken.
        let frame = match cover_wake()? {
            Some(kind) => {
                let mut body = vec![kind.to_byte()];
                body.extend_from_slice(&deposit.encode());
                Frame::new(FrameType::DepositWake, body)
            }
            None => Frame::new(FrameType::Deposit, deposit.encode()),
        };
        match self.transport.exchange(&frame) {
            // A refusal (a full or rate-limited mailbox) costs nothing: it
            // was cover.
            Ok(_) => Ok(TickOutcome::SentPadding),
            Err(_) => Ok(TickOutcome::Offline),
        }
    }

    /// The deposit to send for the outbox's first item. Sealed when it was
    /// queued, to that day's mailbox; if it waited past midnight it is sealed
    /// again, for today's, or the contact — who reads past days only until
    /// they are emptied — might never collect it.
    pub(super) fn current_deposit(&mut self, index: usize) -> Option<Deposit> {
        let item = self.outbox.get(index)?;
        let deposit = item.deposit.clone();
        let fingerprint = item.contact_fingerprint;
        let Some(session) = self.sessions.get(&fingerprint) else {
            return Some(deposit);
        };
        let now = self.clock;
        let current = send_key(&session.established, now);
        if current.queue_id == deposit.queue_id {
            return Some(deposit);
        }
        let today = epoch_of(now);
        // Only a deposit to one of this contact's day mailboxes is resealed:
        // a handshake to an invitation's intro queue is never one.
        let Some(stale) = (today.saturating_sub(OLDEST_EPOCH_BACK)..=today + 1)
            .map(|e| session.established.send_queue.for_epoch(e))
            .find(|q| q.queue_id() == deposit.queue_id)
        else {
            return Some(deposit);
        };
        let Ok(record) = envelope::open(&stale.deposit_key(), &deposit) else {
            return Some(deposit);
        };
        let Ok(resealed) = envelope::seal(&current, &record) else {
            return Some(deposit);
        };
        if let Some(item) = self.outbox.get_mut(index) {
            item.deposit = resealed.clone();
        }
        self.repersist_outbox_item(index);
        Some(resealed)
    }
}

/// One cover deposit in this many carries a message wake hint (D-052): at
/// one deposit a second, a few hundred an hour — far more than anyone sends,
/// so most hinted deposits the relay sees are cover.
pub(super) const COVER_MESSAGE_HINT_ONE_IN: u64 = 12;

/// One cover deposit in this many carries a call wake hint: several an hour,
/// more than anyone places calls.
pub(super) const COVER_CALL_HINT_ONE_IN: u64 = 600;

/// The wake hint, if any, for one cover deposit.
fn cover_wake() -> ClientResult<Option<void_proto::push::WakeKind>> {
    use void_proto::push::WakeKind;
    let roll = rand::below(COVER_MESSAGE_HINT_ONE_IN * COVER_CALL_HINT_ONE_IN)
        .map_err(|_| ClientError::Entropy)?;
    Ok(if roll % COVER_CALL_HINT_ONE_IN == 0 {
        Some(WakeKind::Call)
    } else if roll % COVER_MESSAGE_HINT_ONE_IN == 0 {
        Some(WakeKind::Message)
    } else {
        None
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_share_of_cover_carries_each_wake_hint() {
        use void_proto::push::WakeKind;
        let (mut message, mut call) = (0u32, 0u32);
        let n = 120_000u32;
        for _ in 0..n {
            match super::cover_wake().unwrap() {
                Some(WakeKind::Message) => message += 1,
                Some(WakeKind::Call) => call += 1,
                None => {}
            }
        }
        // Expected 1 in 12 and 1 in 600: about 10,000 and 200.
        assert!(
            (8_500..11_500).contains(&message),
            "message hints: {message}"
        );
        assert!((120..300).contains(&call), "call hints: {call}");
    }

    use super::*;

    #[test]
    fn mailboxes_roundtrip() {
        let mut m = Mailboxes {
            cover_seed: [9u8; 32],
            collect_from: BTreeMap::new(),
        };
        m.collect_from.insert([1u8; 32], 20_000);
        m.collect_from.insert([2u8; 32], 20_001);
        let back = Mailboxes::decode(&m.encode()).unwrap();
        assert_eq!(back.cover_seed, m.cover_seed);
        assert_eq!(back.collect_from, m.collect_from);
        assert!(Mailboxes::decode(&m.encode()[..40]).is_none());
    }
}
