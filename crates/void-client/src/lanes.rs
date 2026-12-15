//! Collecting each mailbox over a circuit of its own (D-048).
//!
//! Until D-048 a client collected every mailbox it reads in one burst, over
//! the one Tor stream that also carried its deposits. A relay that kept logs
//! could therefore group every mailbox one phone reads — a whole contact
//! list, as anonymous ids — and pair the phone depositing into a mailbox with
//! the phone collecting from it. The fix this module provides is a *lane* per
//! mailbox: a stream over circuits shared with nothing else this client
//! opens, polled on its own random schedule. To the relay, each lane is a
//! stranger that collects one mailbox now and then.
//!
//! A lane is driven by the engine and does no thinking of its own: it is told
//! "collect this queue, acknowledging that record, with this challenge if you
//! have one", does it, and reports what came back. Everything that decides
//! anything — what a record means, when it is safe to acknowledge, when to
//! poll next — stays in the engine, on the engine's thread.
//!
//! Two ways to run one:
//!
//! - **Threaded**, in the apps: a [`LaneOpener`] (in `void-tor`, Arti's
//!   isolated client) opens the lane's stream, and a thread of its own does
//!   the blocking exchange, so a slow circuit never holds the engine and the
//!   send stream keeps its one-frame-a-second beat.
//! - **Inline**, for tests and the reference CLI: no opener, and the exchange
//!   runs on the engine's own transport inside `Engine::tick`. Same requests,
//!   same processing; only the isolation is missing.

use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;

use void_proto::queue::{QueueId, QueueSecret};
use void_relay::protocol::{Collect, Delivery, Frame, FrameType};

use crate::transport::Transport;
use crate::{ClientError, ClientResult};

/// Opens streams to the relay, each over circuits isolated from every other
/// stream this client has opened or will open.
pub trait LaneOpener: Send + Sync {
    /// A new stream to the relay. May block for as long as building a
    /// circuit takes; it is only ever called from a lane's own thread.
    fn open(&self) -> ClientResult<Box<dyn Transport>>;
}

/// What one collection from a queue got.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Polled {
    /// The record at the head of the queue — not yet deleted: the next poll
    /// acknowledges it (D-037) — and how many wait behind it.
    Delivered {
        /// The sealed record.
        sealed: Vec<u8>,
        /// Records behind it.
        remaining: u32,
        /// A challenge for the next collection from this queue (D-048).
        next_challenge: Option<[u8; 32]>,
    },
    /// Nothing waiting (the acknowledged record, if any, was deleted).
    Empty {
        /// A challenge for the next collection from this queue.
        next_challenge: Option<[u8; 32]>,
    },
    /// The relay said no: a stale challenge, usually. Ask for a fresh one.
    Refused,
    /// The stream failed. It is dropped; the lane opens another.
    Failed,
}

/// Collect once from `queue` over `transport`: a `Challenge` round trip if
/// there is no challenge in hand, then one `Collect` that acknowledges `ack`
/// and asks for the next challenge.
pub fn poll(
    transport: &mut dyn Transport,
    queue: &QueueSecret,
    challenge: Option<[u8; 32]>,
    ack: [u8; 32],
) -> ClientResult<Polled> {
    let queue_id = queue.queue_id();
    let challenge = match challenge {
        Some(c) => c,
        None => {
            let reply = transport.exchange(&Frame::new(FrameType::Challenge, queue_id.to_vec()))?;
            if reply.kind != FrameType::ChallengeReply || reply.body.len() != 32 {
                return Ok(Polled::Refused);
            }
            let mut c = [0u8; 32];
            c.copy_from_slice(&reply.body);
            c
        }
    };
    let request = Collect {
        queue_id,
        challenge,
        retrieval_public: queue.retrieval_public(),
        proof: queue.prove_retrieval(&challenge),
        ack,
        want_next_challenge: true,
    };
    let response = transport.exchange(&Frame::new(FrameType::Collect, request.encode()))?;
    if response.kind != FrameType::Delivery {
        return Ok(Polled::Refused);
    }
    let delivery = Delivery::decode(&response.body).map_err(|_| ClientError::Protocol)?;
    Ok(if delivery.sealed.is_empty() {
        Polled::Empty {
            next_challenge: delivery.next_challenge,
        }
    } else {
        Polled::Delivered {
            sealed: delivery.sealed,
            remaining: delivery.remaining,
            next_challenge: delivery.next_challenge,
        }
    })
}

/// One request to a lane's thread.
struct Job {
    queue: QueueSecret,
    challenge: Option<[u8; 32]>,
    ack: [u8; 32],
}

/// What a lane's thread reports back.
pub(crate) struct Report {
    /// Which lane: the queue it collects.
    pub id: QueueId,
    /// What the poll got.
    pub polled: Polled,
}

/// A lane's thread, and the way to give it work. Dropping this ends the
/// thread once its current exchange is over, and closes its stream.
pub(crate) struct Worker {
    jobs: Sender<Job>,
}

impl Worker {
    /// Start a lane's thread. It opens its stream when given its first job,
    /// not before: lanes start staggered, and so do their circuits.
    pub(crate) fn spawn(
        id: QueueId,
        opener: Arc<dyn LaneOpener>,
        reports: Sender<Report>,
    ) -> ClientResult<Worker> {
        let (jobs, inbox): (Sender<Job>, Receiver<Job>) = mpsc::channel();
        std::thread::Builder::new()
            .name(String::from("void-lane"))
            // Building a circuit runs Arti's futures on this thread
            // (`Handle::block_on`), and they are deep; the default 2 MiB was
            // enough in testing, this leaves room.
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let mut stream: Option<Box<dyn Transport>> = None;
                while let Ok(job) = inbox.recv() {
                    if stream.as_ref().is_none_or(|s| !s.is_connected()) {
                        stream = opener.open().ok();
                    }
                    let polled = match stream.as_mut() {
                        Some(s) => match poll(&mut **s, &job.queue, job.challenge, job.ack) {
                            Ok(p) => p,
                            Err(_) => {
                                // A stream that failed once is not trusted with
                                // the next request: open another.
                                if let Some(mut s) = stream.take() {
                                    s.disconnect();
                                }
                                Polled::Failed
                            }
                        },
                        None => Polled::Failed,
                    };
                    if reports.send(Report { id, polled }).is_err() {
                        break;
                    }
                }
                if let Some(mut s) = stream.take() {
                    s.disconnect();
                }
            })
            .map_err(|_| ClientError::TorUnavailable)?;
        Ok(Worker { jobs })
    }

    /// Hand the thread a poll. `false` if the thread is gone.
    pub(crate) fn poll(
        &self,
        queue: QueueSecret,
        challenge: Option<[u8; 32]>,
        ack: [u8; 32],
    ) -> bool {
        self.jobs
            .send(Job {
                queue,
                challenge,
                ack,
            })
            .is_ok()
    }
}
