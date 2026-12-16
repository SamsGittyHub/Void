//! `void-relayd` — the mailbox relay daemon.
//!
//! ## Operating a relay
//!
//! The relay binds a loopback port and expects a Tor onion service to forward
//! to it. It never binds a public interface, and it never learns a client IP,
//! because Tor does not give it one. A typical `torrc` fragment:
//!
//! ```text
//! HiddenServiceDir /var/lib/tor/void-relay/
//! HiddenServicePort 9443 127.0.0.1:9443
//! ```
//!
//! The generated `hostname` is the relay's address *and* its public key —
//! FR-TRANS-04's pinning is satisfied by clients knowing that string, with no
//! certificate authority anywhere.
//!
//! ## There is no key registry
//!
//! Retrieval authority is verified intrinsically: a queue identifier is a hash
//! of an Ed25519 public key, and a collector presents that key plus a signature
//! over a relay-issued challenge. So this daemon stores no verification keys,
//! has no registration step, and has no first-registration race. A seized relay
//! yields sealed blobs and nothing else.
//!
//! ## What an operator can and cannot see
//!
//! Cannot: message contents, who sent anything, any client's IP address, or
//! — from the queue ids themselves — which queues belong to one person. Can:
//! that a fixed-size blob was deposited into an opaque queue id, and that one
//! was later collected. `void_relay::store` is written so that adding to that
//! list requires an obvious code change.
//!
//! One thing this daemon deliberately does not record, but an operator who
//! modified it could: when each connection deposits and collects. Since
//! D-048 a client collects each mailbox over a circuit of its own and a
//! conversation's mailbox changes daily, so a connection no longer gives away
//! a client's set of mailboxes; timing still can, and D-048 says how much.
//!
//! ## Restarts (D-049)
//!
//! With `--state FILE`, what the relay holds — sealed records and finished
//! attachments, with their expiry times, nothing else — is written to FILE
//! every few seconds when it changed, and when the daemon is told to stop
//! (SIGTERM, SIGINT), and read back at start. A deployment that restarts the
//! relay (every Railway redeploy does) then loses nothing waiting to be
//! collected.
//!
//! The metrics this daemon prints are aggregate counts only. There is
//! deliberately no per-queue reporting: an operator who could watch one queue's
//! activity would have a surveillance capability the design promises not to
//! build.

use std::sync::Arc;

use void_proto::push::WakeKind;
use void_proto::wake::WakeSecret;
use void_relay::push::PushTarget;
use void_relay::server::{self, NoPush, PushSender, Relay};
use void_relay::store::Config;

#[path = "apns.rs"]
mod apns;

/// A push sender that logs what it would have sent: for testing a relay
/// without an APNs key. Note the signature: where to send and whether it is
/// a message or a call, nothing else — no parameter could hold a sender, a
/// preview or a queue, which is FR-NOTIF-01 enforced by the type system.
struct LoggingPush;

impl PushSender for LoggingPush {
    fn wake(&self, target: &PushTarget, kind: WakeKind, delay_seconds: u64) {
        // Only the first four bytes of the token: a relay log full of push
        // tokens is a record we promised not to keep.
        eprintln!(
            "push {kind:?} to {}… in {delay_seconds}s",
            void_crypto::sha2::hex(&target.alert_token[..4.min(target.alert_token.len())])
        );
    }
}

fn usage() -> ! {
    eprintln!(
        "\
void-relayd — Void mailbox relay

Usage:
  void-relayd [--listen ADDR] [--state FILE] [--ttl-days N] [--rate N]
              [--blob-ttl-days N] [--blob-capacity-mb N]

Options:
  --listen ADDR         Loopback address to bind (default 127.0.0.1:9443).
                        Point a Tor onion service at this; never expose it.
  --state FILE          Keep what is waiting in FILE across restarts.
  --ttl-days N          How long an undelivered record is held (default 14).
  --rate N              Deposits allowed per queue per hour (default 1200).
  --blob-ttl-days N     How long an attachment's sealed blob is held
                        (default 7).
  --blob-capacity-mb N  The most attachment data held at once, in MiB
                        (default 1024). Held in memory.

The relay stores sealed records against opaque queue ids, and attachments'
sealed blobs against hashes of tokens it never keeps. It cannot read either,
cannot tell who deposited or uploaded them, and keeps no record linking one
client's queues or a blob to a queue (docs/DECISIONS.md, \"Retrieval shape\"
and D-032, say what a modified relay could).
"
    );
    std::process::exit(2);
}

/// Write the snapshot beside its path and rename it into place, so a crash
/// mid-write never leaves a half-written file where the good one was.
fn write_snapshot(relay: &Relay, path: &std::path::Path) -> std::io::Result<()> {
    let bytes = relay
        .snapshot()
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, &bytes)?;
    std::fs::rename(&tmp, path)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut listen = "127.0.0.1:9443".to_string();
    let mut state: Option<std::path::PathBuf> = None;
    let mut ttl_days = 14u64;
    let mut rate = void_proto::queue::DEFAULT_DEPOSIT_RATE_PER_HOUR;
    let mut blob_ttl_days = 7u64;
    let mut blob_capacity_mb = 1024usize;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" if i + 1 < args.len() => {
                listen = args[i + 1].clone();
                i += 2;
            }
            "--state" if i + 1 < args.len() => {
                state = Some(std::path::PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--ttl-days" if i + 1 < args.len() => {
                ttl_days = args[i + 1].parse().unwrap_or_else(|_| usage());
                i += 2;
            }
            "--rate" if i + 1 < args.len() => {
                rate = args[i + 1].parse().unwrap_or_else(|_| usage());
                i += 2;
            }
            "--blob-ttl-days" if i + 1 < args.len() => {
                blob_ttl_days = args[i + 1].parse().unwrap_or_else(|_| usage());
                i += 2;
            }
            "--blob-capacity-mb" if i + 1 < args.len() => {
                blob_capacity_mb = args[i + 1].parse().unwrap_or_else(|_| usage());
                i += 2;
            }
            _ => usage(),
        }
    }

    if !listen.starts_with("127.0.0.1:") && !listen.starts_with("[::1]:") {
        eprintln!(
            "Refusing to bind {listen}: the relay must listen on loopback only, \n\
             with a Tor onion service forwarding to it. Binding a public interface \n\
             would expose client IP addresses that the design promises never to see."
        );
        std::process::exit(1);
    }

    let config = Config {
        ttl_seconds: ttl_days * 24 * 60 * 60,
        deposit_rate_per_hour: rate,
        blobs: void_relay::blobs::BlobConfig {
            ttl_seconds: blob_ttl_days * 24 * 60 * 60,
            capacity_bytes: blob_capacity_mb.saturating_mul(1024 * 1024),
            ..void_relay::blobs::BlobConfig::default()
        },
        ..Config::default()
    };

    // D-052: an APNs key in the environment turns on pushes to iPhones.
    // Without one the relay still works; iPhones are told of messages only
    // while Void runs.
    let push: Box<dyn PushSender> = match apns::Apns::from_env() {
        Ok(Some(apns)) => {
            eprintln!("pushes: through Apple");
            Box::new(apns)
        }
        Ok(None) if std::env::var("VOID_PUSH_LOG").is_ok() => Box::new(LoggingPush),
        Ok(None) => {
            eprintln!("pushes: off (no VOID_APNS_KEY)");
            Box::new(NoPush)
        }
        Err(e) => {
            eprintln!("pushes: off — {e}");
            Box::new(NoPush)
        }
    };

    let relay = Arc::new(Relay::new(config, push));

    if let Some(path) = &state {
        match std::fs::read(path) {
            Ok(bytes) => match relay.restore_snapshot(&bytes, server::now()) {
                Ok((records, blobs)) => {
                    eprintln!(
                        "restored {records} records and {blobs} attachments from {}",
                        path.display()
                    )
                }
                // Never start by throwing away what may be people's messages
                // because the file looked wrong: stop, and let whoever runs
                // this look at it.
                Err(e) => {
                    eprintln!(
                        "could not read {}: {e}; move it aside to start empty",
                        path.display()
                    );
                    std::process::exit(1);
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                eprintln!("could not read {}: {e}", path.display());
                std::process::exit(1);
            }
        }
        let stopping = Arc::new(std::sync::atomic::AtomicBool::new(false));
        for signal in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
            if let Err(e) = signal_hook::flag::register(signal, Arc::clone(&stopping)) {
                eprintln!("could not watch for signal {signal}: {e}");
                std::process::exit(1);
            }
        }
        let keeper = Arc::clone(&relay);
        let path = path.clone();
        std::thread::spawn(move || {
            let mut last_written = 0u64;
            let mut since = 0u32;
            loop {
                std::thread::sleep(std::time::Duration::from_millis(250));
                let stop = stopping.load(std::sync::atomic::Ordering::Relaxed);
                since += 1;
                // Every five seconds when something changed, and always on
                // the way out.
                let changed = keeper.changes() != last_written;
                if stop || (changed && since >= 20) {
                    since = 0;
                    last_written = keeper.changes();
                    if let Err(e) = write_snapshot(&keeper, &path) {
                        eprintln!("could not write {}: {e}", path.display());
                    }
                }
                if stop {
                    eprintln!("stopping: state written to {}", path.display());
                    std::process::exit(0);
                }
            }
        });
    }

    // Retention sweep (FR-MSG-08) and wake-registration expiry.
    let sweeper = Arc::clone(&relay);
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(300));
        let now = server::now();
        let epoch = WakeSecret::epoch(now);
        match sweeper.sweep(now, epoch) {
            Ok(n) if n > 0 => eprintln!("swept {n} expired records and blobs"),
            Ok(_) => {}
            Err(e) => eprintln!("sweep failed: {e}"),
        }
    });

    eprintln!("void-relayd listening on {listen}");
    eprintln!("ttl: {ttl_days}d, rate limit: {rate}/queue/hour");
    eprintln!("attachments: held {blob_ttl_days}d, at most {blob_capacity_mb} MiB in memory");
    eprintln!("Point a Tor onion service at this address.");

    if let Err(e) = server::listen(relay, &listen) {
        eprintln!("relay stopped: {e}");
        std::process::exit(1);
    }
}
