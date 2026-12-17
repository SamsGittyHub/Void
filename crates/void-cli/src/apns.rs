//! Sending pushes through Apple (D-052).
//!
//! The relay wakes an iPhone by asking Apple's push service to: an alert
//! that says only "New message", or a VoIP push that rings through CallKit
//! and says nothing at all. Neither names who it is from or what it is
//! about — the relay does not know — and the iPhone fetches the message
//! itself, over Tor, as it fetches everything.
//!
//! Requests go out with `curl` over HTTP/2, carrying a JSON Web Token
//! signed by `openssl` with the relay operator's APNs key. Both are system
//! tools in the relay's image: no new Rust dependency, and none with the
//! open timing advisory that the pure-Rust P-256 crates carry. This is the one connection a
//! relay makes that is not through Tor: to Apple, which already knows
//! which phone it delivers to. The relay's own address stays an onion
//! service; Apple sees the host the relay runs on.
//!
//! Configuration, from the environment:
//!
//! - `VOID_APNS_KEY`: the `.p8` key's contents (PEM), or
//!   `VOID_APNS_KEY_FILE`: a path to it
//! - `VOID_APNS_KEY_ID`: its ten-character key id
//! - `VOID_APNS_TEAM_ID`: the Apple developer team id
//! - `VOID_APNS_TOPIC`: the app's bundle id (default `app.void.Void`)

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use std::path::PathBuf;
use void_proto::push::WakeKind;
use void_relay::push::PushTarget;
use void_relay::server::PushSender;

/// At most this many pushes waiting or in flight; past it they are dropped,
/// as a phone that is not woken still gets its messages when next opened.
const MAX_IN_FLIGHT: usize = 256;

/// A JSON Web Token is good for an hour; one is made again after this long.
const TOKEN_REFRESH_SECONDS: u64 = 40 * 60;

pub struct Apns {
    /// The `.p8` key, in a file only this user can read.
    key: PathBuf,
    key_id: String,
    team_id: String,
    topic: String,
    token: Mutex<Option<(String, u64)>>,
    in_flight: Arc<AtomicUsize>,
    gone: Arc<Mutex<Vec<Vec<u8>>>>,
    sent: Arc<AtomicUsize>,
    failed: Arc<AtomicUsize>,
}

impl Apns {
    /// From the environment, or why not. `Ok(None)` when no key is set.
    pub fn from_env() -> Result<Option<Apns>, String> {
        let key = match (
            std::env::var("VOID_APNS_KEY"),
            std::env::var("VOID_APNS_KEY_FILE"),
        ) {
            (Ok(pem), _) if !pem.trim().is_empty() => {
                // Pasted into a dashboard, a multi-line key often arrives on
                // one line — spaces or literal "\n"s where the breaks were.
                write_private_key(&normalize_pem(&pem))?
            }
            (_, Ok(path)) if !path.trim().is_empty() => PathBuf::from(path.trim()),
            _ => return Ok(None),
        };
        let key_id = std::env::var("VOID_APNS_KEY_ID")
            .map_err(|_| "VOID_APNS_KEY_ID is not set".to_string())?;
        let team_id = std::env::var("VOID_APNS_TEAM_ID")
            .map_err(|_| "VOID_APNS_TEAM_ID is not set".to_string())?;
        let topic =
            std::env::var("VOID_APNS_TOPIC").unwrap_or_else(|_| "app.void.Void".to_string());
        let check = sign(&key, b"void").ok_or_else(|| {
            "VOID_APNS_KEY could not sign: is it an APNs .p8 key, and is openssl installed?"
                .to_string()
        })?;
        debug_assert_eq!(check.len(), 64);
        Ok(Some(Apns {
            key,
            key_id: key_id.trim().to_string(),
            team_id: team_id.trim().to_string(),
            topic: topic.trim().to_string(),
            token: Mutex::new(None),
            in_flight: Arc::new(AtomicUsize::new(0)),
            gone: Arc::new(Mutex::new(Vec::new())),
            sent: Arc::new(AtomicUsize::new(0)),
            failed: Arc::new(AtomicUsize::new(0)),
        }))
    }

    fn bearer(&self) -> Option<String> {
        let now = unix_now();
        let mut cached = self.token.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((token, made)) = cached.as_ref() {
            if now.saturating_sub(*made) < TOKEN_REFRESH_SECONDS {
                return Some(token.clone());
            }
        }
        let token = jwt(&self.key, &self.key_id, &self.team_id, now)?;
        *cached = Some((token.clone(), now));
        Some(token)
    }
}

impl PushSender for Apns {
    fn wake(&self, target: &PushTarget, kind: WakeKind, delay_seconds: u64) {
        let (token, topic, push_type, payload, collapse) = match kind {
            WakeKind::Message => (
                target.alert_token.clone(),
                self.topic.clone(),
                "alert",
                r#"{"aps":{"alert":{"body":"New message"},"sound":"default","content-available":1}}"#,
                Some("void-message"),
            ),
            // A phone that never gave a VoIP token is told with an alert.
            WakeKind::Call if target.voip_token.is_empty() => (
                target.alert_token.clone(),
                self.topic.clone(),
                "alert",
                r#"{"aps":{"alert":{"body":"Incoming call"},"sound":"default","interruption-level":"time-sensitive"}}"#,
                Some("void-call"),
            ),
            WakeKind::Call => (
                target.voip_token.clone(),
                format!("{}.voip", self.topic),
                "voip",
                r#"{"aps":{},"void":"call"}"#,
                None,
            ),
        };
        if self.in_flight.fetch_add(1, Ordering::SeqCst) >= MAX_IN_FLIGHT {
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            self.failed.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let host = if target.production {
            "https://api.push.apple.com"
        } else {
            "https://api.sandbox.push.apple.com"
        };
        let url = format!("{host}/3/device/{}", hex(&token));
        let Some(bearer) = self.bearer() else {
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            self.failed.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let in_flight = Arc::clone(&self.in_flight);
        let gone = Arc::clone(&self.gone);
        let sent = Arc::clone(&self.sent);
        let failed = Arc::clone(&self.failed);
        let alert_token = target.alert_token.clone();
        std::thread::spawn(move || {
            if delay_seconds > 0 {
                std::thread::sleep(Duration::from_secs(delay_seconds));
            }
            let status = post(&url, &bearer, &topic, push_type, collapse, payload);
            match status {
                Some(200) => {
                    sent.fetch_add(1, Ordering::Relaxed);
                }
                // The phone deleted the app or turned pushes off: forget it.
                Some(410) | Some(400) if push_type == "alert" => {
                    failed.fetch_add(1, Ordering::Relaxed);
                    gone.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(alert_token);
                }
                _ => {
                    failed.fetch_add(1, Ordering::Relaxed);
                }
            }
            in_flight.fetch_sub(1, Ordering::SeqCst);
        });
    }

    fn gone(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.gone.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// POST one push; the HTTP status, if there was an answer.
fn post(
    url: &str,
    bearer: &str,
    topic: &str,
    push_type: &str,
    collapse: Option<&str>,
    payload: &str,
) -> Option<u16> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "--silent",
        "--http2",
        "--max-time",
        "20",
        "--output",
        "/dev/null",
    ])
    .args(["--write-out", "%{http_code}"])
    .args(["--header", &format!("authorization: bearer {bearer}")])
    .args(["--header", &format!("apns-topic: {topic}")])
    .args(["--header", &format!("apns-push-type: {push_type}")])
    .args(["--header", "apns-priority: 10"])
    .args(["--header", "apns-expiration: 0"]);
    if let Some(id) = collapse {
        cmd.args(["--header", &format!("apns-collapse-id: {id}")]);
    }
    cmd.args(["--data-binary", "@-", url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().ok()?;
    child.stdin.take()?.write_all(payload.as_bytes()).ok()?;
    let out = child.wait_with_output().ok()?;
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

/// An APNs provider token: ES256 over `{"alg":"ES256","kid":…}.{"iss":…,"iat":…}`.
fn jwt(key: &std::path::Path, key_id: &str, team_id: &str, now: u64) -> Option<String> {
    let header = b64url(format!(r#"{{"alg":"ES256","kid":"{key_id}"}}"#).as_bytes());
    let claims = b64url(format!(r#"{{"iss":"{team_id}","iat":{now}}}"#).as_bytes());
    let signing_input = format!("{header}.{claims}");
    let signature = sign(key, signing_input.as_bytes())?;
    Some(format!("{signing_input}.{}", b64url(&signature)))
}

/// ECDSA P-256 over SHA-256 with `openssl`, as JWS wants it: r ‖ s, 64 bytes.
fn sign(key: &std::path::Path, message: &[u8]) -> Option<Vec<u8>> {
    let mut child = Command::new("openssl")
        .args(["dgst", "-sha256", "-sign"])
        .arg(key)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(message).ok()?;
    let out = child.wait_with_output().ok()?;
    if !out.status.success() {
        return None;
    }
    der_to_raw(&out.stdout)
}

/// `SEQUENCE { INTEGER r, INTEGER s }` → r ‖ s, each left-padded to 32.
fn der_to_raw(der: &[u8]) -> Option<Vec<u8>> {
    fn integer(b: &[u8]) -> Option<(&[u8], &[u8])> {
        let (&tag, rest) = b.split_first()?;
        let (&len, rest) = rest.split_first()?;
        if tag != 0x02 || len as usize > rest.len() || len > 33 {
            return None;
        }
        let (value, rest) = rest.split_at(len as usize);
        let value = match value {
            [0, tail @ ..] => tail,
            v => v,
        };
        (value.len() <= 32).then_some((value, rest))
    }
    let (&tag, rest) = der.split_first()?;
    let (&len, body) = rest.split_first()?;
    if tag != 0x30 || len as usize != body.len() {
        return None;
    }
    let (r, rest) = integer(body)?;
    let (s, rest) = integer(rest)?;
    if !rest.is_empty() {
        return None;
    }
    let mut out = vec![0u8; 64];
    out[32 - r.len()..32].copy_from_slice(r);
    out[64 - s.len()..].copy_from_slice(s);
    Some(out)
}

/// Rebuild a PEM private key that lost its line breaks (or gained quotes,
/// `\r`s or literal `\n`s) on the way into an environment variable. A bare
/// base64 body without the BEGIN/END lines is accepted too.
fn normalize_pem(raw: &str) -> String {
    const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
    const END: &str = "-----END PRIVATE KEY-----";
    let text = raw.replace("\\n", "\n");
    let text = text.trim().trim_matches(|c| c == '"' || c == '\'');
    let body = match (text.find(BEGIN), text.find(END)) {
        (Some(b), Some(e)) if b + BEGIN.len() <= e => &text[b + BEGIN.len()..e],
        _ => text,
    };
    let body: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    let mut out = String::from(BEGIN);
    out.push('\n');
    for line in body.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(line));
        out.push('\n');
    }
    out.push_str(END);
    out.push('\n');
    out
}

/// Put a key from the environment in a file `openssl` can read and no one
/// else can.
fn write_private_key(pem: &str) -> Result<PathBuf, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = std::env::temp_dir().join(format!("void-apns-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("APNs key directory: {e}"))?;
    let path = dir.join("key.p8");
    let _ = std::fs::remove_file(&path);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("APNs key file: {e}"))?;
    f.write_all(pem.trim().as_bytes())
        .and_then(|()| f.write_all(b"\n"))
        .map_err(|e| format!("APNs key file: {e}"))?;
    Ok(path)
}

fn b64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(ALPHABET[((n >> (18 - 6 * i)) & 0x3F) as usize] as char);
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_that_lost_its_line_breaks_is_rebuilt() {
        // Not a real key: only the shape matters here.
        let body = "QUJD".repeat(30);
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n{}\n-----END PRIVATE KEY-----\n",
            &body[..64],
            &body[64..]
        );
        assert_eq!(normalize_pem(&pem), pem);
        assert_eq!(normalize_pem(&pem.replace('\n', " ")), pem);
        assert_eq!(normalize_pem(&pem.replace('\n', "\\n")), pem);
        assert_eq!(normalize_pem(&pem.replace('\n', "\r\n")), pem);
        assert_eq!(normalize_pem(&format!("\"{}\"", pem.trim())), pem);
        assert_eq!(normalize_pem(&body), pem);
    }

    #[test]
    fn base64url_matches_the_rfc_vectors_without_padding() {
        assert_eq!(b64url(b""), "");
        assert_eq!(b64url(b"f"), "Zg");
        assert_eq!(b64url(b"fo"), "Zm8");
        assert_eq!(b64url(b"foo"), "Zm9v");
        assert_eq!(b64url(b"foobar"), "Zm9vYmFy");
        assert_eq!(b64url(&[0xFB, 0xFF]), "-_8");
    }

    #[test]
    fn a_der_signature_becomes_sixty_four_bytes() {
        // r with a leading zero (high bit set), s short.
        let mut der = vec![0x30, 0, 0x02, 33, 0];
        der.extend([0x80; 32]);
        der.extend([0x02, 2, 0x01, 0x02]);
        der[1] = (der.len() - 2) as u8;
        let raw = der_to_raw(&der).unwrap();
        assert_eq!(&raw[..32], &[0x80; 32]);
        assert_eq!(&raw[32..62], &[0; 30]);
        assert_eq!(&raw[62..], &[1, 2]);
        assert!(der_to_raw(&der[..der.len() - 1]).is_none());
    }

    #[test]
    fn a_provider_token_is_signed_by_the_key() {
        // Needs openssl, as the relay's image has; skipped where it is not.
        let dir = std::env::temp_dir().join(format!("void-apns-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("key.p8");
        let made = Command::new("sh")
            .arg("-c")
            .arg(format!(
                "openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out {}",
                key.display()
            ))
            .status();
        if !made.map(|s| s.success()).unwrap_or(false) {
            return;
        }
        let token = jwt(&key, "ABC123DEFG", "TEAM123456", 1_700_000_000).unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], b64url(br#"{"alg":"ES256","kid":"ABC123DEFG"}"#));
        assert_eq!(decode_b64url(parts[2]).len(), 64);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn decode_b64url(s: &str) -> Vec<u8> {
        let val = |c: u8| -> u32 {
            match c {
                b'A'..=b'Z' => u32::from(c - b'A'),
                b'a'..=b'z' => u32::from(c - b'a') + 26,
                b'0'..=b'9' => u32::from(c - b'0') + 52,
                b'-' => 62,
                _ => 63,
            }
        };
        let mut out = Vec::new();
        for chunk in s.as_bytes().chunks(4) {
            let mut n = 0u32;
            for (i, c) in chunk.iter().enumerate() {
                n |= val(*c) << (18 - 6 * i);
            }
            for i in 0..chunk.len() - 1 {
                out.push((n >> (16 - 8 * i)) as u8);
            }
        }
        out
    }
}
