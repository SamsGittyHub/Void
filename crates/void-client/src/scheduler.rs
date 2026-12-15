//! The send scheduler: one fixed-size deposit per emission slot, real or
//! cover (FR-MSG-06), and nothing else.
//!
//! ## What v1.0 got wrong, and what this does instead
//!
//! PRD v1.0 specified 24/7 chaffing at a **user-configurable** 1–10 KB/s. §2.3
//! dismantles that on two grounds, and both are encoded here as invariants:
//!
//! 1. *A configurable rate is a per-user fingerprint.* It partitions users into
//!    buckets an observer can tell apart, which is the opposite of an anonymity
//!    set. So [`PAD_INTERVAL_MS`](void_proto::record::PAD_INTERVAL_MS) is a
//!    protocol constant and this module exposes no way to change it.
//! 2. *Foreground-only chaff is worse than none.* On iOS the app is suspended
//!    within seconds of backgrounding, so cover traffic that stops when the app
//!    closes is a direct signal of when the user has the app open. Void
//!    therefore does not claim continuous cover traffic at all. It claims
//!    something narrower and true: **while a connection is open, the traffic on
//!    it is constant-rate and uniform-size, so an observer cannot tell whether
//!    any given emission carries a message.**
//!
//! ## Since D-048: only deposits
//!
//! Until D-048 a slot could also be a retrieval of every queue at once, timed
//! by a jittered schedule quantised to this grid (D-014). Collection now runs
//! on lanes — one isolated circuit per mailbox, each polled on its own random
//! schedule (`crate::lanes`) — so this stream carries deposits only: a real
//! record when the outbox has one, and otherwise a sealed dummy record
//! deposited into one of this device's own cover mailboxes, which the relay
//! cannot tell from a real deposit. "Padding" below means that.

use std::time::Duration;

use void_proto::record::PAD_INTERVAL_MS;

use crate::ClientResult;

/// What the scheduler wants done next.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    /// Emit a real payload record from the outbox.
    SendPayload,
    /// Emit a cover deposit. Indistinguishable on the wire from a payload.
    SendPadding,
    /// Nothing is due yet; sleep for this long.
    Wait(Duration),
}

/// Drives the constant-rate emission schedule.
///
/// The scheduler is a pure state machine over a caller-supplied clock, so tests
/// can run a simulated month in milliseconds and assert on the resulting
/// traffic shape.
pub struct Scheduler {
    /// Milliseconds since some fixed origin, supplied by the caller.
    next_emit_ms: u64,
    connected: bool,
    emitted_payload: u64,
    emitted_padding: u64,
}

impl Scheduler {
    /// New scheduler, starting at `now_ms`.
    pub fn new(now_ms: u64) -> ClientResult<Scheduler> {
        Ok(Scheduler {
            next_emit_ms: now_ms,
            connected: false,
            emitted_payload: 0,
            emitted_padding: 0,
        })
    }

    /// Tell the scheduler whether a connection is open.
    ///
    /// Cover traffic only flows while connected — see the module docs for why
    /// Void does not pretend otherwise.
    pub fn set_connected(&mut self, connected: bool, now_ms: u64) {
        if connected && !self.connected {
            // Starting a connection resets the emission phase, so the first
            // emission is not at a predictable offset from the last session.
            self.next_emit_ms = now_ms;
        }
        self.connected = connected;
    }

    /// Is a connection open?
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.connected
    }

    /// What should happen at `now_ms`?
    ///
    /// ## The invariant
    ///
    /// The schedule produces **exactly one deposit per [`PAD_INTERVAL_MS`]**,
    /// always, while connected. What varies is whether it carries a message,
    /// never its timing: `outbox_has_work` influences *what* is emitted and
    /// never *when*. That is the property FR-MSG-06 asks for: a user with a
    /// full outbox and a user with an empty one emit at exactly the same
    /// times.
    pub fn poll(&mut self, now_ms: u64, outbox_has_work: bool) -> ClientResult<Action> {
        if !self.connected {
            // Disconnected: nothing is emitted, and the caller should attempt
            // to reconnect rather than fall back to another path.
            return Ok(Action::Wait(Duration::from_millis(PAD_INTERVAL_MS)));
        }

        if now_ms < self.next_emit_ms {
            let until = self.next_emit_ms.saturating_sub(now_ms);
            return Ok(Action::Wait(Duration::from_millis(until.max(1))));
        }

        // Advance the grid. If we have fallen far behind — the app was
        // suspended, which on iOS is the normal case — resynchronise to the
        // present rather than emitting the backlog. A catch-up burst would
        // announce exactly when the user reopened the app.
        self.next_emit_ms = self.next_emit_ms.saturating_add(PAD_INTERVAL_MS);
        if self.next_emit_ms <= now_ms {
            self.next_emit_ms = now_ms.saturating_add(PAD_INTERVAL_MS);
        }

        if outbox_has_work {
            self.emitted_payload += 1;
            Ok(Action::SendPayload)
        } else {
            self.emitted_padding += 1;
            Ok(Action::SendPadding)
        }
    }

    /// How many payload records have been emitted.
    #[must_use]
    pub fn payload_count(&self) -> u64 {
        self.emitted_payload
    }

    /// How many cover records have been emitted.
    #[must_use]
    pub fn padding_count(&self) -> u64 {
        self.emitted_padding
    }

    /// Bytes of cover traffic emitted so far, for the opt-in aggregate metric
    /// in PRD §12. Counted locally and never reported without consent.
    #[must_use]
    pub fn padding_bytes(&self) -> u64 {
        self.emitted_padding * (void_proto::record::RECORD_SIZE as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_emitted_while_disconnected() {
        let mut s = Scheduler::new(0).unwrap();
        for t in (0..100_000).step_by(1000) {
            assert!(matches!(s.poll(t, true).unwrap(), Action::Wait(_)));
        }
        assert_eq!(s.payload_count(), 0);
        assert_eq!(s.padding_count(), 0);
    }

    #[test]
    fn emission_is_constant_rate_regardless_of_traffic() {
        // The core property: the emission schedule does not depend on whether
        // the user is actually sending anything.
        let run = |has_work: bool| -> Vec<u64> {
            let mut s = Scheduler::new(0).unwrap();
            s.set_connected(true, 0);
            let mut times = Vec::new();
            let mut t = 0u64;
            while t < 60_000 {
                // Every non-Wait action is one frame on the wire, and the
                // grid must be identical whether or not there is work.
                match s.poll(t, has_work).unwrap() {
                    Action::SendPayload | Action::SendPadding => times.push(t),
                    Action::Wait(_) => {}
                }
                t += 100;
            }
            times
        };
        let busy = run(true);
        let idle = run(false);
        assert_eq!(
            busy, idle,
            "emission times must not depend on outbox contents"
        );
        assert!(
            busy.len() >= 11,
            "expected ~60 frames in 60s, got {}",
            busy.len()
        );
    }

    #[test]
    fn emissions_are_spaced_by_the_pad_interval() {
        let mut s = Scheduler::new(0).unwrap();
        s.set_connected(true, 0);
        let mut times = Vec::new();
        let mut t = 0u64;
        while t < 60_000 {
            if !matches!(s.poll(t, false).unwrap(), Action::Wait(_)) {
                times.push(t);
            }
            t += 50;
        }
        for w in times.windows(2) {
            let gap = w[1] - w[0];
            assert!(
                gap.abs_diff(PAD_INTERVAL_MS) <= 50,
                "gap {gap} is not the pad interval"
            );
        }
    }

    #[test]
    fn payload_is_emitted_when_the_outbox_has_work() {
        let mut s = Scheduler::new(0).unwrap();
        s.set_connected(true, 0);
        let mut t = 0u64;
        while s.payload_count() == 0 && t < 200_000 {
            let _ = s.poll(t, true).unwrap();
            t += PAD_INTERVAL_MS;
        }
        assert!(s.payload_count() > 0, "a full outbox must eventually send");

        let before = s.padding_count();
        let mut t2 = t;
        while s.padding_count() == before && t2 < t + 200_000 {
            let _ = s.poll(t2, false).unwrap();
            t2 += PAD_INTERVAL_MS;
        }
        assert!(
            s.padding_count() > before,
            "an empty outbox must emit cover traffic"
        );
    }

    #[test]
    fn a_suspended_app_does_not_emit_a_catch_up_burst() {
        // On iOS the app is suspended for minutes at a time. Emitting the
        // backlog on resume would announce exactly when the user opened it.
        let mut s = Scheduler::new(0).unwrap();
        s.set_connected(true, 0);
        let _ = s.poll(0, false).unwrap();

        // Jump forward ten minutes, as if suspended.
        let resume = 600_000u64;
        let mut emissions = 0;
        // A little over one slot's worth of time: at most one slot's frame,
        // plus the one due immediately on resuming.
        let window = PAD_INTERVAL_MS + PAD_INTERVAL_MS / 5;
        for t in (resume..resume + window).step_by((PAD_INTERVAL_MS / 50) as usize) {
            if !matches!(s.poll(t, false).unwrap(), Action::Wait(_)) {
                emissions += 1;
            }
        }
        assert!(
            emissions <= 2,
            "resume produced a burst of {emissions} emissions"
        );
    }

    #[test]
    fn reconnecting_resets_the_emission_phase() {
        let mut s = Scheduler::new(0).unwrap();
        s.set_connected(true, 0);
        s.poll(0, false).unwrap();
        s.set_connected(false, 1000);
        s.set_connected(true, 50_000);
        // The first frame after reconnecting is immediate, not at an offset
        // that would leak how long the app was away.
        assert!(!matches!(s.poll(50_000, false).unwrap(), Action::Wait(_)));
    }

    #[test]
    fn cover_traffic_stays_within_the_monthly_budget() {
        // NFR-PERF-03 asked for under 50 MB/month; D-040 chose one record a
        // second, for speed, and this budget with it. Two hours connected per
        // day.
        let mut s = Scheduler::new(0).unwrap();
        s.set_connected(true, 0);
        let two_hours_ms = 2 * 60 * 60 * 1000u64;
        let mut t = 0u64;
        while t < two_hours_ms {
            let _ = s.poll(t, false).unwrap();
            t += 250;
        }
        let monthly = s.padding_bytes() * 30;
        assert!(
            monthly <= 216 * 1024 * 1024,
            "cover traffic would be {} MB/month",
            monthly / 1024 / 1024
        );
    }

    #[test]
    fn every_slot_is_a_deposit_on_the_grid() {
        // Since D-048 nothing but deposits rides this stream: every slot is
        // one, on the grid, whatever the outbox holds.
        let mut s = Scheduler::new(0).unwrap();
        s.set_connected(true, 0);
        let mut t = 0u64;
        let mut frames = 0;
        while t < 300_000 {
            match s.poll(t, t % 7_000 < 2_000).unwrap() {
                Action::Wait(_) => {}
                Action::SendPayload | Action::SendPadding => {
                    assert_eq!(t % PAD_INTERVAL_MS, 0, "off-grid frame at {t}");
                    frames += 1;
                }
            }
            t += 100;
        }
        assert_eq!(frames, 300);
    }

    #[test]
    fn wait_durations_are_never_zero() {
        let mut s = Scheduler::new(0).unwrap();
        s.set_connected(true, 0);
        s.poll(0, false).unwrap();
        if let Action::Wait(d) = s.poll(1, false).unwrap() {
            assert!(d.as_millis() > 0, "a zero wait would spin the CPU");
        }
    }
}
