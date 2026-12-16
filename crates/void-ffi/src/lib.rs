//! # void-ffi
//!
//! The C ABI the Swift and Kotlin clients call.
//!
//! ## Why this is hand-written and not UniFFI
//!
//! PRD §11 Phase 3 says "UniFFI bindings". UniFFI is the right tool and
//! `docs/DECISIONS.md#d-010` records the intent to adopt it. This crate is a
//! hand-written C ABI because the build environment for this revision has no
//! package registry, and because writing it out once makes the FFI surface
//! explicit — which for the *one* place the memory-safe core meets
//! platform-managed memory is worth doing deliberately.
//!
//! NFR-SEC-02 permits `unsafe` only at "a small, explicitly enumerated and
//! separately reviewed FFI boundary". This crate is that boundary and it is the
//! only crate in the workspace without `#![forbid(unsafe_code)]`. Everything
//! `unsafe` in Void is in this file, and it is all of one shape: converting a
//! caller-supplied pointer and length into a slice.
//!
//! ## The rules this boundary follows
//!
//! 1. **No panics cross the boundary.** Every entry point wraps its body in
//!    `catch_unwind`. A panic unwinding into Swift or Kotlin is undefined
//!    behaviour, and a crash in a messaging app under duress is worse than an
//!    error code.
//! 2. **No secrets in returned strings.** Buffers the platform allocates are
//!    outside our zeroization discipline, so nothing secret is ever returned by
//!    value — the platform gets handles and opaque bytes, never key material.
//! 3. **Every buffer is freed by the side that allocated it.** `void_free_bytes`
//!    is the only way to release something this crate returned.
//! 4. **Null and zero-length inputs are valid and produce errors, not crashes.**
//!    The platform layer is not trusted to be correct; it is another attack
//!    surface.

#![deny(missing_docs)]
#![allow(clippy::missing_safety_doc)]

use std::ffi::CStr;
use std::os::raw::{c_char, c_int};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;

use void_client::engine::{Engine, SecurityMode, TickOutcome};
use void_proto::fingerprint;
use void_proto::identity::Identity;
use void_proto::queue::QueueId;
use void_store::model::Settings;
use void_store::vault::{DURESS_CONFIRMATION_PHRASE, DURESS_DISCLOSURE};

/// Status codes returned across the boundary.
///
/// Deliberately coarse, matching `ProtoError`'s reasoning: a caller — and
/// therefore anything an attacker can observe through the UI — must not be able
/// to distinguish a bad MAC from a bad key.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VoidStatus {
    /// Success.
    Ok = 0,
    /// A pointer was null or a length was zero where that is not allowed.
    BadArgument = 1,
    /// The operation failed.
    Failed = 2,
    /// The network is unreachable; messages are queued (FR-TRANS-05).
    Offline = 3,
    /// The contact's identity key changed; sending is blocked (FR-DISC-05).
    KeyChanged = 4,
    /// The database is locked or its key has been destroyed.
    Locked = 5,
    /// An internal invariant failed. Reported rather than panicking.
    Internal = 6,
    /// The invitation has expired. The person who made it needs to make a new
    /// one.
    Expired = 7,
    /// A conversation with this person already exists (see
    /// `void_client::ClientError::AlreadyConnected` for why this refuses).
    AlreadyConnected = 8,
    /// The invitation is the user's own.
    OwnInvite = 9,
    /// The invitation is parked on a different relay from the one this app
    /// uses.
    WrongRelay = 10,
    /// The file is larger than [`void_attachment_max_bytes`].
    TooLarge = 11,
    /// The transfer was cancelled.
    Cancelled = 12,
    /// The user is no longer in that group, or the change is one only the
    /// group's admin can make (D-035).
    NotInGroup = 13,
    /// The user blocked that person (D-047).
    Blocked = 14,
    /// A recovery file did not open: wrong passphrase, or a damaged file
    /// (D-047). One answer for both, as for every decryption.
    BadPassphrase = 15,
}

/// The largest `now` this boundary accepts: 3000-01-01T00:00:00Z, in Unix
/// seconds.
///
/// Every `now` crossing the boundary is in **seconds** (`now_ms` parameters
/// say so in their name). A millisecond value passed by mistake is about a
/// thousand times larger than any plausible time in seconds, so it lands far
/// past this bound and is refused as [`VoidStatus::BadArgument`]. That mix-up
/// is not hypothetical: the Android app made it, and its invitations expired
/// 3.6 seconds after they were created.
const MAX_PLAUSIBLE_UNIX_SECONDS: u64 = 32_503_680_000;

/// Whether `now` can be a time in seconds. See [`MAX_PLAUSIBLE_UNIX_SECONDS`].
fn plausible_seconds(now: u64) -> bool {
    now <= MAX_PLAUSIBLE_UNIX_SECONDS
}

/// An owned byte buffer handed to the platform.
///
/// The platform must return it to [`void_free_bytes`]. It never contains key
/// material — see rule 2 in the crate documentation.
#[repr(C)]
pub struct VoidBytes {
    /// Pointer to the data, or null.
    pub data: *mut u8,
    /// Length in bytes.
    pub len: usize,
}

impl VoidBytes {
    fn empty() -> VoidBytes {
        VoidBytes {
            data: std::ptr::null_mut(),
            len: 0,
        }
    }

    fn from_vec(mut v: Vec<u8>) -> VoidBytes {
        v.shrink_to_fit();
        let len = v.len();
        let data = v.as_mut_ptr();
        std::mem::forget(v);
        VoidBytes { data, len }
    }
}

/// An opaque handle to an engine.
pub struct VoidEngine {
    inner: Mutex<Engine>,
    /// Where this engine's attachments' sealed copies live, for an engine
    /// opened with [`void_engine_open`]. Fixed for the engine's life, so read
    /// without the lock: sealing and opening files never waits on a tick.
    attachments: Option<std::path::PathBuf>,
    /// Unix seconds of the last sweep of attachments no message points at.
    last_attachment_sweep: std::sync::atomic::AtomicU64,
    /// What each attachment in the history is, by id, as the engine last
    /// reported it — so showing an image never waits on the engine's lock,
    /// which a tick holds for as long as the network makes it wait. Only what
    /// the encrypted database already holds; emptied by duress.
    attachment_cache:
        Mutex<std::collections::HashMap<void_proto::attachment::BlobId, CachedAttachment>>,
}

/// One attachment as the cache keeps it.
#[derive(Clone)]
struct CachedAttachment {
    attachment: void_proto::attachment::Attachment,
    incoming: bool,
}

impl VoidEngine {
    fn new(engine: Engine, attachments: Option<std::path::PathBuf>) -> VoidEngine {
        VoidEngine {
            inner: Mutex::new(engine),
            attachments,
            last_attachment_sweep: std::sync::atomic::AtomicU64::new(0),
            attachment_cache: Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn remember_attachment(&self, attachment: &void_proto::attachment::Attachment, incoming: bool) {
        if let Ok(mut cache) = self.attachment_cache.lock() {
            cache.insert(
                attachment.blob_id(),
                CachedAttachment {
                    attachment: attachment.clone(),
                    incoming,
                },
            );
        }
    }

    /// The attachment `id` names: from the cache, or from the engine — which
    /// may wait on its lock — the first time.
    fn find_attachment(&self, id: &void_proto::attachment::BlobId) -> Option<CachedAttachment> {
        if let Some(found) = self
            .attachment_cache
            .lock()
            .ok()
            .and_then(|cache| cache.get(id).cloned())
        {
            return Some(found);
        }
        let guard = self.inner.lock().ok()?;
        let Some((attachment, conversation, direction)) = guard.attachment(id) else {
            // A profile picture (D-042): one upload serves every contact, so
            // whoever fetches it never deletes it from the relay.
            let picture = guard.profile_attachment(id)?;
            drop(guard);
            self.remember_attachment(&picture, false);
            return Some(CachedAttachment {
                attachment: picture,
                incoming: false,
            });
        };
        // "Incoming" here means "delete from the relay once fetched", which a
        // group's file never is: the other members still need it.
        let incoming =
            direction == void_store::model::Direction::Incoming && !guard.is_group(&conversation);
        drop(guard);
        self.remember_attachment(&attachment, incoming);
        Some(CachedAttachment {
            attachment,
            incoming,
        })
    }
}

/// Convert a caller pointer and length into a slice.
///
/// # Safety
/// `ptr` must be valid for `len` bytes, or null with `len == 0`.
unsafe fn slice_from<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return if len == 0 { Some(&[]) } else { None };
    }
    Some(std::slice::from_raw_parts(ptr, len))
}

/// Run `f`, converting any panic into [`VoidStatus::Internal`].
fn guard<F: FnOnce() -> VoidStatus>(f: F) -> VoidStatus {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(VoidStatus::Internal)
}

fn guard_bytes<F: FnOnce() -> VoidBytes>(f: F) -> VoidBytes {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| VoidBytes::empty())
}

// --- lifecycle ---------------------------------------------------------------

/// Create an engine with a freshly generated identity, held in memory only.
///
/// Generation is entirely offline (FR-ID-04): no network round trip, no server
/// state, nothing to register. Nothing it holds outlives the process, so this
/// is for tests; the apps use [`void_engine_open`].
///
/// # Safety
/// `out` must be a valid pointer to a `*mut VoidEngine`.
#[no_mangle]
pub unsafe extern "C" fn void_engine_new(out: *mut *mut VoidEngine) -> VoidStatus {
    if out.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(identity) = Identity::generate() else {
            return VoidStatus::Failed;
        };
        // The platform layer supplies a Tor-routed transport through
        // `void_engine_attach_tor`; until then the engine has none and every
        // send queues, which is the correct fail-closed default.
        let Ok(engine) = Engine::new(
            identity,
            Settings::default(),
            Box::new(void_client::transport::NullTransport::new()),
            SecurityMode::Enforcing,
            0,
        ) else {
            return VoidStatus::Failed;
        };
        *out = Box::into_raw(Box::new(VoidEngine::new(engine, None)));
        VoidStatus::Ok
    })
}

/// The database file inside the data directory [`void_engine_open`] is given.
const DATABASE_FILE: &str = "void.db";

/// The directory inside the data directory holding attachments' sealed copies.
const ATTACHMENTS_DIR: &str = "attachments";

/// Open this device's engine: restore it if it has run here before, otherwise
/// create it with a freshly generated identity. The apps call this, not
/// [`void_engine_new`], which keeps nothing past the process.
///
/// `kek` is the 32-byte key-encryption key the platform's hardware keystore
/// released for this launch (Secure Enclave on iOS, Keystore on Android), and
/// `backing` says truthfully what protects it at rest on this device
/// (NFR-COMP-02). This crate copies it into a vault used only to unwrap the
/// database key, and zeroizes every copy it made before returning. Deleting
/// the hardware key — duress destruction's irreversible step — stays the
/// platform's job (D-017).
///
/// `data_dir` must be app-private and excluded from backup (FR-STOR-05); it is
/// created if missing. The engine starts on a transport that carries nothing,
/// so every send queues until [`void_engine_attach_tor`] (FR-TRANS-05).
///
/// Returns `Locked` if the key does not open the existing database — a wrong
/// key, or one destroyed by a duress PIN. Never falls back to creating a new
/// database in its place: that would silently replace the user's identity,
/// which every contact would then see as a key change.
///
/// # Safety
/// `data_dir` must be a valid, NUL-terminated UTF-8 string. `kek` must point
/// to 32 readable bytes. `out` must be a valid pointer to a `*mut VoidEngine`.
#[no_mangle]
pub unsafe extern "C" fn void_engine_open(
    data_dir: *const c_char,
    kek: *const u8,
    backing: VoidVaultBacking,
    now_ms: u64,
    out: *mut *mut VoidEngine,
) -> VoidStatus {
    if data_dir.is_null() || kek.is_null() || out.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(dir) = CStr::from_ptr(data_dir).to_str() else {
            return VoidStatus::BadArgument;
        };
        let dir = std::path::Path::new(dir);
        if std::fs::create_dir_all(dir).is_err() {
            return VoidStatus::Failed;
        }
        let mut key = [0u8; 32];
        std::ptr::copy_nonoverlapping(kek, key.as_mut_ptr(), 32);
        // The vault takes its own copy (and zeroizes it when dropped at the end
        // of this call); this one is wiped immediately.
        let vault = void_store::vault::PlatformVault::new(key, backing.to_store());
        void_crypto::Zeroize::zeroize(&mut key);

        let backend = void_store::db::FileBackend::new(dir.join(DATABASE_FILE));
        let transport = Box::new(void_client::transport::NullTransport::new());
        let engine = if void_store::db::Backend::exists(&backend) {
            let db = match void_store::db::Database::open(backend, &vault) {
                Ok(db) => db,
                Err(void_store::StoreError::VaultDestroyed) => return VoidStatus::Locked,
                Err(_) => return VoidStatus::Failed,
            };
            Engine::restore(Box::new(db), transport, SecurityMode::Enforcing, now_ms)
        } else {
            let Ok((identity, seeds)) = Identity::generate_with_seeds() else {
                return VoidStatus::Failed;
            };
            let Ok(db) = void_store::db::Database::create(
                backend,
                &vault,
                void_crypto::argon2::Params::DEFAULT,
            ) else {
                return VoidStatus::Failed;
            };
            Engine::new_persisted(
                identity,
                &seeds,
                Settings::default(),
                transport,
                SecurityMode::Enforcing,
                now_ms,
                Box::new(db),
            )
        };
        let Ok(engine) = engine else {
            return VoidStatus::Failed;
        };
        let attachments = dir.join(ATTACHMENTS_DIR);
        if create_private_dir(&attachments).is_err() {
            return VoidStatus::Failed;
        }
        let handle = VoidEngine::new(engine, Some(attachments));
        sweep_attachments(&handle);
        *out = Box::into_raw(Box::new(handle));
        VoidStatus::Ok
    })
}

/// Make a directory only its owner can enter, as D-031 requires of every
/// directory the apps make — and close one an earlier build left open.
fn create_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// The stored history with one contact, oldest first — what a conversation
/// screen shows when it reopens after a restart.
///
/// Layout, repeated per message:
///
/// ```text
///   u64 LE(id)           the record's id: stable for the message's life
///   u8(direction)        1 = sent by us, 2 = received
///   u8(delivery)         0 queued, 1 sent, 2 delivered, 3 failed, 4 received
///   u64 LE(timestamp)    Unix seconds, local clock
///   u32 LE(text_len) || raw(text)        for a file, its caption
///   u8(kind)             0 = text, 1 = a file (D-032), followed by:
///     raw(attachment_id : 16)
///     u64 LE(size)                       bytes
///     u16 LE(width) || u16 LE(height)    pixels, 0 if unknown
///     u16 LE(name_len) || raw(name)
///     u16 LE(mime_len) || raw(mime)
///     u8(local)          1 if this device holds the sealed copy, so
///                        [`void_engine_attachment_read`] can open it now
///   u8(group)            0 = an ordinary message; 1 = a notice about a group
///                        ("Ada added Cal"); 2 = a group post (D-035),
///                        followed by:
///     raw(author : 32)                   the author's fingerprint
///     u16 LE(name_len) || raw(name)      what to call them
/// ```
///
/// Never the attachment's key or token: those stay in the core, and the id is
/// only the relay address, which the relay already sees.
///
/// Empty for an engine with no store attached.
///
/// # Safety
/// `engine` must be valid and `fingerprint` must point to 32 readable bytes.
/// Free the result with [`void_free_bytes`].
#[no_mangle]
pub unsafe extern "C" fn void_engine_messages(
    engine: *const VoidEngine,
    fingerprint: *const u8,
) -> VoidBytes {
    if engine.is_null() || fingerprint.is_null() {
        return VoidBytes::empty();
    }
    guard_bytes(|| {
        let mut fp = [0u8; 32];
        std::ptr::copy_nonoverlapping(fingerprint, fp.as_mut_ptr(), 32);
        let Ok(guard) = (*engine).inner.lock() else {
            return VoidBytes::empty();
        };
        let Ok(messages) = guard.messages_with_ids(&fp) else {
            return VoidBytes::empty();
        };
        drop(guard);
        for (_, m) in &messages {
            if let Some(a) = &m.attachment {
                // A group's file is fetched by every member, so no one
                // member deletes it from the relay: it expires there instead.
                (*engine).remember_attachment(
                    a,
                    m.direction == void_store::model::Direction::Incoming && m.group_post.is_none(),
                );
            }
        }
        let names = author_names(&*engine, &fp, &messages);
        let dir = (*engine).attachments.as_deref();
        VoidBytes::from_vec(encode_stored_messages(
            &messages,
            |id| dir.is_some_and(|d| sealed_copy_path(d, id).is_file()),
            |author| names.get(author).cloned().unwrap_or_default(),
        ))
    })
}

/// The name to show for each author in a group's history.
///
/// # Safety
/// `engine` must be valid.
unsafe fn author_names(
    engine: &VoidEngine,
    conversation: &[u8; 32],
    messages: &[(u64, void_store::model::StoredMessage)],
) -> std::collections::BTreeMap<[u8; 32], String> {
    let mut names = std::collections::BTreeMap::new();
    let Ok(guard) = engine.inner.lock() else {
        return names;
    };
    let Some(group) = guard.group(conversation) else {
        return names;
    };
    for (_, m) in messages {
        if let Some(post) = &m.group_post {
            names
                .entry(post.author)
                .or_insert_with(|| guard.member_name(group, &post.author));
        }
    }
    names
}

fn encode_stored_messages(
    messages: &[(u64, void_store::model::StoredMessage)],
    is_local: impl Fn(&void_proto::attachment::BlobId) -> bool,
    author_name: impl Fn(&[u8; 32]) -> String,
) -> Vec<u8> {
    use void_store::model::{DeliveryState, Direction};
    let mut out = Vec::new();
    for (id, m) in messages {
        out.extend_from_slice(&id.to_le_bytes());
        out.push(match m.direction {
            Direction::Outgoing => 1u8,
            Direction::Incoming => 2u8,
        });
        out.push(match m.delivery {
            DeliveryState::Queued => 0u8,
            DeliveryState::Deposited => 1,
            DeliveryState::Collected => 2,
            DeliveryState::Failed => 3,
            DeliveryState::Received => 4,
            DeliveryState::Read => 5,
        });
        out.extend_from_slice(&m.timestamp.to_le_bytes());
        out.extend_from_slice(&(m.body.len() as u32).to_le_bytes());
        out.extend_from_slice(m.body.as_bytes());
        match &m.attachment {
            None => out.push(0),
            Some(a) => {
                let blob = a.blob_id();
                out.push(1);
                out.extend_from_slice(&blob);
                out.extend_from_slice(&a.size.to_le_bytes());
                out.extend_from_slice(&a.width.to_le_bytes());
                out.extend_from_slice(&a.height.to_le_bytes());
                out.extend_from_slice(&(a.name.len() as u16).to_le_bytes());
                out.extend_from_slice(a.name.as_bytes());
                out.extend_from_slice(&(a.mime.len() as u16).to_le_bytes());
                out.extend_from_slice(a.mime.as_bytes());
                out.push(u8::from(is_local(&blob)));
            }
        }
        match (&m.group_post, m.notice) {
            (Some(post), _) => {
                out.push(2);
                out.extend_from_slice(&post.author);
                let name = author_name(&post.author);
                let name = void_proto::group::truncate(&name, u16::MAX as usize);
                out.extend_from_slice(&(name.len() as u16).to_le_bytes());
                out.extend_from_slice(name.as_bytes());
            }
            (None, true) => out.push(1),
            (None, false) => out.push(0),
        }
    }
    out
}

/// Destroy an engine, zeroizing its secrets.
///
/// # Safety
/// `engine` must have come from [`void_engine_new`] or [`void_engine_open`]
/// and must not be used after.
#[no_mangle]
pub unsafe extern "C" fn void_engine_free(engine: *mut VoidEngine) {
    if engine.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        drop(Box::from_raw(engine));
    }));
}

/// Free a buffer this crate returned.
///
/// # Safety
/// `bytes` must have come from this crate and must not be used after.
#[no_mangle]
pub unsafe extern "C" fn void_free_bytes(bytes: VoidBytes) {
    if bytes.data.is_null() || bytes.len == 0 {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        drop(Vec::from_raw_parts(bytes.data, bytes.len, bytes.len));
    }));
}

// --- duress and the lock screen ----------------------------------------------
//
// FR-STOR-02's destruction has two halves, split across the boundary on
// purpose. Destroying the hardware vault key is a platform API call —
// `SecItemDelete` on iOS, `KeyStore.deleteEntry` on Android — that this crate
// has no reason to wrap, since void-ffi has no platform code of its own (see
// the module docs) and the call has nothing to do with anything Rust holds.
// What crosses this boundary is the two things that *are* the core's job:
// classifying the PIN the user typed, and erasing what this process holds
// once the platform has already destroyed the key.
//
// The lock screen's flow is therefore:
//   1. `void_pin_check` — classify the entered PIN.
//   2. On `Duress`, the platform calls `SecItemDelete` (or equivalent) itself.
//   3. `void_engine_duress_destroy` — erase the local store and RAM.
//   4. The platform navigates to a first-run screen. Also pure UI.

/// An opaque handle to a PIN verifier.
pub struct VoidPinVerifier {
    inner: void_store::vault::PinVerifier,
}

/// How an entered PIN classified.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VoidPinOutcome {
    /// The normal unlock PIN.
    Unlock = 0,
    /// The duress PIN. The platform must destroy the vault key, call
    /// [`void_engine_duress_destroy`], and show a first-run screen.
    Duress = 1,
    /// Neither PIN. Count a failed attempt.
    Wrong = 2,
    /// The check itself failed (e.g. entropy unavailable). Treat as neither
    /// PIN — never as a reason to skip counting a failed attempt.
    Error = 3,
}

/// Build a PIN verifier from an unlock PIN and an optional duress PIN.
///
/// `duress_pin` may be null (with `duress_pin_len == 0`) — FR-STOR-02 makes
/// the duress PIN opt-in. Uses [`void_crypto::argon2::Params::DEFAULT`], the
/// same cost as the database's own key derivation.
///
/// # Safety
/// `out` must be a valid pointer to a `*mut VoidPinVerifier`. `unlock_pin` and
/// `salt` must be valid for their lengths; `duress_pin` likewise, or null with
/// length zero.
#[no_mangle]
pub unsafe extern "C" fn void_pin_verifier_new(
    unlock_pin: *const u8,
    unlock_pin_len: usize,
    duress_pin: *const u8,
    duress_pin_len: usize,
    salt: *const u8,
    salt_len: usize,
    out: *mut *mut VoidPinVerifier,
) -> VoidStatus {
    if out.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let (Some(unlock), Some(salt)) = (
            slice_from(unlock_pin, unlock_pin_len),
            slice_from(salt, salt_len),
        ) else {
            return VoidStatus::BadArgument;
        };
        let duress = if duress_pin_len == 0 {
            None
        } else {
            match slice_from(duress_pin, duress_pin_len) {
                Some(d) => Some(d),
                None => return VoidStatus::BadArgument,
            }
        };
        let Ok(inner) = void_store::vault::PinVerifier::new(
            unlock,
            duress,
            salt,
            void_crypto::argon2::Params::DEFAULT,
        ) else {
            return VoidStatus::Failed;
        };
        *out = Box::into_raw(Box::new(VoidPinVerifier { inner }));
        VoidStatus::Ok
    })
}

/// Free a PIN verifier.
///
/// # Safety
/// `verifier` must have come from [`void_pin_verifier_new`] and must not be
/// used after.
#[no_mangle]
pub unsafe extern "C" fn void_pin_verifier_free(verifier: *mut VoidPinVerifier) {
    if verifier.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        drop(Box::from_raw(verifier));
    }));
}

/// Classify an entered PIN.
///
/// Always does the same work regardless of which PIN (if either) matches —
/// see [`void_store::vault::PinVerifier::check`] for why that matters.
///
/// # Safety
/// `verifier` must be valid. `pin` must be valid for `pin_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn void_pin_check(
    verifier: *const VoidPinVerifier,
    pin: *const u8,
    pin_len: usize,
) -> VoidPinOutcome {
    if verifier.is_null() {
        return VoidPinOutcome::Error;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(pin) = slice_from(pin, pin_len) else {
            return VoidPinOutcome::Error;
        };
        match (*verifier).inner.check(pin) {
            Ok(void_store::vault::PinOutcome::Unlock) => VoidPinOutcome::Unlock,
            Ok(void_store::vault::PinOutcome::Duress) => VoidPinOutcome::Duress,
            Ok(void_store::vault::PinOutcome::Wrong) => VoidPinOutcome::Wrong,
            Err(_) => VoidPinOutcome::Error,
        }
    }))
    .unwrap_or(VoidPinOutcome::Error)
}

/// The second half of duress destruction (FR-STOR-02): erase the local store
/// and every session, contact, and queued message this process holds.
///
/// Call this only after the platform has already destroyed the hardware
/// vault key — that destruction, not this call, is what makes the data
/// unrecoverable. This method still runs, and still wipes what it can, even
/// on an engine with no store attached, so that a caller cannot skip the RAM
/// wipe by forgetting to check first.
///
/// # Safety
/// `engine` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_engine_duress_destroy(engine: *mut VoidEngine) -> VoidStatus {
    if engine.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        let destroyed = guard.duress_destroy();
        if let Ok(mut cache) = (*engine).attachment_cache.lock() {
            cache.clear();
        }
        // The sealed copies were unreadable the moment the vault key went —
        // their keys were in the database it opened — so this is the same
        // defence in depth as erasing the database: no intact ciphertext left
        // beside a key nobody has.
        if let Some(dir) = &(*engine).attachments {
            let _ = std::fs::remove_dir_all(dir);
        }
        match destroyed {
            Ok(()) => VoidStatus::Ok,
            Err(_) => VoidStatus::Failed,
        }
    })
}

// --- Tor -----------------------------------------------------------------
//
// void-ffi is the only place in the workspace that links both void-client
// and void-tor — the platform-facing static/dynamic library the app embeds
// necessarily contains both halves of the seam D-009 describes, even though
// void-client itself never depends on void-tor and knows nothing about it.
// These two functions are the entire surface: bootstrap once, then attach
// the resulting circuit to an engine with `void_engine_attach_tor`. There is
// no third function that skips either step.

/// An opaque handle to a bootstrapped Arti client.
pub struct VoidTorHandle {
    inner: void_tor::TorHandle,
}

/// Bootstrap Arti, storing its state and cache under the given directories.
///
/// **Blocks the calling thread** until bootstrap succeeds or fails — this is
/// a network operation, commonly tens of seconds, and the platform layer
/// must call it off the main/UI thread.
///
/// # Safety
/// `out` must be a valid pointer to a `*mut VoidTorHandle`. `state_dir` and
/// `cache_dir` must be valid, NUL-terminated UTF-8 strings.
#[no_mangle]
pub unsafe extern "C" fn void_tor_bootstrap(
    state_dir: *const c_char,
    cache_dir: *const c_char,
    out: *mut *mut VoidTorHandle,
) -> VoidStatus {
    if out.is_null() || state_dir.is_null() || cache_dir.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let (Ok(state_dir), Ok(cache_dir)) = (
            CStr::from_ptr(state_dir).to_str(),
            CStr::from_ptr(cache_dir).to_str(),
        ) else {
            return VoidStatus::BadArgument;
        };
        match void_tor::TorHandle::bootstrap(
            std::path::Path::new(state_dir),
            std::path::Path::new(cache_dir),
        ) {
            Ok(inner) => {
                *out = Box::into_raw(Box::new(VoidTorHandle { inner }));
                VoidStatus::Ok
            }
            // FR-TRANS-05: bootstrap failure is not partial success. The
            // caller gets `Offline` and queues, exactly as if a circuit it
            // already had had died.
            Err(_) => VoidStatus::Offline,
        }
    })
}

/// Free a Tor handle.
///
/// # Safety
/// `handle` must have come from [`void_tor_bootstrap`] and must not be used
/// after, including by any [`VoidEngine`] still holding a transport built
/// from it — see [`void_engine_attach_tor`].
#[no_mangle]
pub unsafe extern "C" fn void_tor_free(handle: *mut VoidTorHandle) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        drop(Box::from_raw(handle));
    }));
}

/// Open a circuit to `onion_address` on `port` and make it `engine`'s
/// transport.
///
/// This is the whole of FR-TRANS-04's pinning: `onion_address` is the
/// relay's Tor v3 public key, encoded, and it is used for nothing but
/// dialling — there is no certificate authority anywhere in this path, and
/// nothing here could fall back to reaching `onion_address` any other way.
///
/// # Safety
/// `engine` and `tor` must be valid. `onion_address` must be a valid,
/// NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn void_engine_attach_tor(
    engine: *mut VoidEngine,
    tor: *const VoidTorHandle,
    onion_address: *const c_char,
    port: u16,
) -> VoidStatus {
    if engine.is_null() || tor.is_null() || onion_address.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(onion_address) = CStr::from_ptr(onion_address).to_str() else {
            return VoidStatus::BadArgument;
        };
        let transport = match (*tor).inner.connect(onion_address, port) {
            Ok(t) => t,
            Err(_) => return VoidStatus::Offline,
        };
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.set_transport(Box::new(transport)) {
            Ok(()) => {
                // What short invitations made here name, and what ones opened
                // here must name.
                guard.set_relay(&format!("{onion_address}:{port}"));
                // Each mailbox is collected over circuits of its own (D-048).
                guard.set_lane_opener(Some(std::sync::Arc::new(
                    (*tor).inner.lane_dialer(onion_address, port),
                )));
                VoidStatus::Ok
            }
            Err(_) => VoidStatus::Failed,
        }
    })
}

// --- conversations -------------------------------------------------------
//
// The shapes here are deliberately simple, fixed-layout byte encodings —
// `(fingerprint: 32 bytes) || (u32 LE length) || (UTF-8 text)`, repeated —
// rather than a serialization framework, for the same reason `void-proto`'s
// own wire format is hand-written: this is the most attacker-exposed code
// in the system, and an explicit reader the platform team can audit in ten
// minutes is worth more than a dependency. Each function's doc comment
// states its exact layout.

/// Publish an invitation (FR-DISC-01, FR-DISC-02) and return its link.
///
/// `out_link` receives the `void://` link — render it as a QR code or share
/// sheet text; both are the same string. `out_invite_id` receives 16 bytes
/// naming this invitation in [`void_engine_take_contact_events`] and
/// [`void_engine_cancel_invite`].
///
/// `relay_hint` is where the invitation is parked; empty (null with length 0)
/// means the relay [`void_engine_attach_tor`] attached. `my_label` travels
/// inside the encrypted invitation and is shown to whoever opens it.
/// `contact_label` never leaves the device: it becomes the name of whoever
/// accepts. Either may be empty.
///
/// The link is short — one QR code — because the invitation itself is parked
/// on the relay; see [`void_engine_invite_status`] for how far along that is.
///
/// The engine keeps the invitation and watches for its acceptance on its own
/// schedule; the platform does nothing but tick and drain contact events. Any
/// number of invitations can be outstanding at once.
///
/// `now` and `ttl_seconds` are in **seconds**. A millisecond `now` is refused
/// as `BadArgument` rather than misread.
///
/// # Safety
/// `engine` must be valid. Each pointer/length pair must be valid for its
/// length. `out_link` must be a valid output pointer and `out_invite_id` must
/// be valid for 16 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_create_invite(
    engine: *mut VoidEngine,
    relay_hint: *const u8,
    relay_hint_len: usize,
    my_label: *const u8,
    my_label_len: usize,
    contact_label: *const u8,
    contact_label_len: usize,
    now: u64,
    ttl_seconds: u64,
    out_link: *mut VoidBytes,
    out_invite_id: *mut u8,
) -> VoidStatus {
    if engine.is_null() || out_link.is_null() || out_invite_id.is_null() {
        return VoidStatus::BadArgument;
    }
    if !plausible_seconds(now) {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let (Some(hint), Some(my_label), Some(contact_label)) = (
            slice_from(relay_hint, relay_hint_len),
            slice_from(my_label, my_label_len),
            slice_from(contact_label, contact_label_len),
        ) else {
            return VoidStatus::BadArgument;
        };
        let (Ok(my_label), Ok(contact_label)) = (
            std::str::from_utf8(my_label),
            std::str::from_utf8(contact_label),
        ) else {
            return VoidStatus::BadArgument;
        };
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.create_invite(hint, my_label, contact_label, now, ttl_seconds) {
            Ok(created) => {
                *out_link = VoidBytes::from_vec(created.link.into_bytes());
                std::ptr::copy_nonoverlapping(created.id.as_ptr(), out_invite_id, 16);
                VoidStatus::Ok
            }
            Err(e) => client_status(e),
        }
    })
}

/// Withdraw an invitation. A handshake sent against it afterwards is never
/// answered. Returns `Failed` if it was not outstanding (already accepted,
/// expired, or cancelled).
///
/// # Safety
/// `engine` must be valid and `invite_id` must point to 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_cancel_invite(
    engine: *mut VoidEngine,
    invite_id: *const u8,
) -> VoidStatus {
    if engine.is_null() || invite_id.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let mut id: QueueId = [0u8; 16];
        std::ptr::copy_nonoverlapping(invite_id, id.as_mut_ptr(), 16);
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        if guard.cancel_invite(&id) {
            VoidStatus::Ok
        } else {
            VoidStatus::Failed
        }
    })
}

/// Drain everything that has happened to contacts and invitations since the
/// last drain. Call it after every [`void_engine_tick`].
///
/// Layout, repeated per event:
///
/// ```text
///   u8(kind)              1 = someone accepted one of our invitations
///                         2 = one of our invitations expired unaccepted
///                         3 = an invitation the user opened is ready to confirm
///                         4 / 5 / 6 = one the user opened could not be used:
///                                     expired / invalid / never arrived
///                         7 = a contact confirmed the session this side sends
///                             on: whoever we connected with has us (D-038)
///                         8 = something the list or the conversation shows
///                             about a contact changed: they set the
///                             disappearing-message timer (D-047)
///                         9 = messages were deleted — expired, or a history
///                             cleared — so histories on screen should be
///                             read again (D-047)
///   raw(id : 16)          our invitation's id (1, 2) or the fetch id (3–6);
///                         zero for 7, 8, 9
///   raw(fingerprint : 32) kind 1: the new contact; kind 3: who made the
///                         invitation; kinds 7, 8: the contact; otherwise zero
///   u16 LE(name_len)      || raw(name)      kind 1: the contact's local name;
///                                           kind 3: the name the invitation
///                                           carried; otherwise empty
///   u32 LE(message_len)   || raw(message)   kind 1: their first message, which
///                                           may be empty; otherwise empty
/// ```
///
/// # Safety
/// `engine` must be valid. Free the result with [`void_free_bytes`].
#[no_mangle]
pub unsafe extern "C" fn void_engine_take_contact_events(engine: *mut VoidEngine) -> VoidBytes {
    if engine.is_null() {
        return VoidBytes::empty();
    }
    guard_bytes(|| {
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidBytes::empty();
        };
        VoidBytes::from_vec(encode_contact_events(&guard.take_contact_events()))
    })
}

fn encode_contact_events(events: &[void_client::engine::ContactEvent]) -> Vec<u8> {
    use void_client::engine::ContactEvent;
    let mut out = Vec::new();
    for event in events {
        match event {
            ContactEvent::Added {
                invite_id,
                contact_fingerprint,
                name,
                first_message,
            } => {
                out.push(1u8);
                out.extend_from_slice(invite_id);
                out.extend_from_slice(contact_fingerprint);
                // Contact names are bounded far below this; the clamp is so a
                // pathological one cannot make the length field lie.
                let name = &name.as_bytes()[..name.len().min(u16::MAX as usize)];
                out.extend_from_slice(&(name.len() as u16).to_le_bytes());
                out.extend_from_slice(name);
                out.extend_from_slice(&(first_message.len() as u32).to_le_bytes());
                out.extend_from_slice(first_message.as_bytes());
            }
            ContactEvent::InviteExpired { invite_id } => {
                out.push(2u8);
                out.extend_from_slice(invite_id);
                out.extend_from_slice(&[0u8; 32]);
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
            }
            ContactEvent::InviteReady {
                fetch_id,
                inviter_label,
                inviter_fingerprint,
            } => {
                out.push(3u8);
                out.extend_from_slice(fetch_id);
                out.extend_from_slice(inviter_fingerprint);
                // Bounded by `MAX_LABEL_LEN` already; the clamp keeps the
                // length field honest regardless.
                let label = &inviter_label.as_bytes()[..inviter_label.len().min(u16::MAX as usize)];
                out.extend_from_slice(&(label.len() as u16).to_le_bytes());
                out.extend_from_slice(label);
                out.extend_from_slice(&0u32.to_le_bytes());
            }
            ContactEvent::InviteFailed { fetch_id, reason } => {
                out.push(match reason {
                    void_client::engine::InviteFailure::Expired => 4u8,
                    void_client::engine::InviteFailure::Invalid => 5u8,
                    void_client::engine::InviteFailure::TimedOut => 6u8,
                });
                out.extend_from_slice(fetch_id);
                out.extend_from_slice(&[0u8; 32]);
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
            }
            ContactEvent::Confirmed {
                contact_fingerprint,
            } => {
                out.push(7u8);
                out.extend_from_slice(&[0u8; 16]);
                out.extend_from_slice(contact_fingerprint);
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
            }
            ContactEvent::Changed {
                contact_fingerprint,
            } => {
                out.push(8u8);
                out.extend_from_slice(&[0u8; 16]);
                out.extend_from_slice(contact_fingerprint);
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
            }
            ContactEvent::HistoryChanged => {
                out.push(9u8);
                out.extend_from_slice(&[0u8; 16]);
                out.extend_from_slice(&[0u8; 32]);
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
            }
        }
    }
    out
}

/// Open an invitation someone gave the user — scanned or pasted — and start
/// collecting it (FR-DISC-01). Nothing about the contact list changes yet.
///
/// Writes a 16-byte id to `out_fetch_id`. Watch [`void_engine_take_contact_events`]
/// for kind 3 (ready: show who it is from, then [`void_engine_confirm_invite`])
/// or kinds 4–6 (it could not be used). A full `void://c/` link is ready at
/// once; a short `void://i/` one is collected from the relay, normally within
/// one emission slot.
///
/// Returns `BadArgument` for something that is not a Void invitation,
/// `Expired`, `WrongRelay` for one parked on another relay, and `OwnInvite`
/// for the user's own. `now` is in seconds.
///
/// # Safety
/// `engine` must be valid, `link` a valid NUL-terminated UTF-8 string, and
/// `out_fetch_id` valid for 16 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_open_invite(
    engine: *mut VoidEngine,
    link: *const c_char,
    now: u64,
    out_fetch_id: *mut u8,
) -> VoidStatus {
    if engine.is_null() || link.is_null() || out_fetch_id.is_null() {
        return VoidStatus::BadArgument;
    }
    if !plausible_seconds(now) {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(link) = CStr::from_ptr(link).to_str() else {
            return VoidStatus::BadArgument;
        };
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.open_invite(link, now) {
            Ok(id) => {
                std::ptr::copy_nonoverlapping(id.as_ptr(), out_fetch_id, 16);
                VoidStatus::Ok
            }
            Err(e) => client_status(e),
        }
    })
}

/// Connect using an invitation reported ready. Writes the new contact's
/// fingerprint to `out_fingerprint`.
///
/// `local_name` may be empty, to use the name the invitation carried.
/// `first_message` may be empty, to connect without saying anything yet —
/// the other side shows nothing for it. `now` is in seconds.
///
/// Returns `AlreadyConnected` if this person is already a contact the user has
/// heard from — ask, then call [`void_engine_confirm_invite_again`] — `OwnInvite`
/// for the user's own invitation, and `Expired` if it expired while the user
/// was deciding.
///
/// # Safety
/// `engine` must be valid, `fetch_id` must point to 16 readable bytes,
/// `local_name` and `first_message` must be valid NUL-terminated UTF-8
/// strings, and `out_fingerprint` must be valid for 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_confirm_invite(
    engine: *mut VoidEngine,
    fetch_id: *const u8,
    local_name: *const c_char,
    first_message: *const c_char,
    now: u64,
    out_fingerprint: *mut u8,
) -> VoidStatus {
    confirm_fetched(
        engine,
        fetch_id,
        local_name,
        first_message,
        now,
        out_fingerprint,
        false,
    )
}

/// [`void_engine_confirm_invite`] for someone who is already a contact, once
/// the user has said to connect again — because the other person does not
/// see them, for instance after reinstalling. The session it replaces is kept
/// until both ends agree (D-038), so connecting again by mistake costs
/// nothing. An empty `local_name` keeps the name the contact already has.
///
/// # Safety
/// As [`void_engine_confirm_invite`].
#[no_mangle]
pub unsafe extern "C" fn void_engine_confirm_invite_again(
    engine: *mut VoidEngine,
    fetch_id: *const u8,
    local_name: *const c_char,
    first_message: *const c_char,
    now: u64,
    out_fingerprint: *mut u8,
) -> VoidStatus {
    confirm_fetched(
        engine,
        fetch_id,
        local_name,
        first_message,
        now,
        out_fingerprint,
        true,
    )
}

unsafe fn confirm_fetched(
    engine: *mut VoidEngine,
    fetch_id: *const u8,
    local_name: *const c_char,
    first_message: *const c_char,
    now: u64,
    out_fingerprint: *mut u8,
    again: bool,
) -> VoidStatus {
    if engine.is_null()
        || fetch_id.is_null()
        || local_name.is_null()
        || first_message.is_null()
        || out_fingerprint.is_null()
    {
        return VoidStatus::BadArgument;
    }
    if !plausible_seconds(now) {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let (Ok(local_name), Ok(first_message)) = (
            CStr::from_ptr(local_name).to_str(),
            CStr::from_ptr(first_message).to_str(),
        ) else {
            return VoidStatus::BadArgument;
        };
        let mut id: QueueId = [0u8; 16];
        std::ptr::copy_nonoverlapping(fetch_id, id.as_mut_ptr(), 16);
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        let result = if again {
            guard.confirm_invite_again(&id, local_name, first_message, now)
        } else {
            guard.confirm_invite(&id, local_name, first_message, now)
        };
        match result {
            Ok(fingerprint) => {
                std::ptr::copy_nonoverlapping(fingerprint.as_ptr(), out_fingerprint, 32);
                VoidStatus::Ok
            }
            Err(e) => client_status(e),
        }
    })
}

/// How many records still wait to go out to one contact — right after
/// connecting with their invitation, the handshake leaving, which the app
/// shows so nobody puts their phone away halfway. -1 on a bad argument.
///
/// # Safety
/// `engine` must be valid and `fingerprint` must point to 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_pending_records(
    engine: *const VoidEngine,
    fingerprint: *const u8,
) -> i32 {
    if engine.is_null() || fingerprint.is_null() {
        return -1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let mut fp = [0u8; 32];
        std::ptr::copy_nonoverlapping(fingerprint, fp.as_mut_ptr(), 32);
        let Ok(guard) = (*engine).inner.lock() else {
            return -1;
        };
        i32::try_from(guard.pending_records_for(&fp)).unwrap_or(i32::MAX)
    }))
    .unwrap_or(-1)
}

/// 1 if anything from this contact has arrived on the session the user sends
/// on — for someone who connected with the contact's invitation, that the
/// contact has accepted it — 0 if not, -1 on a bad argument.
///
/// # Safety
/// `engine` must be valid and `fingerprint` must point to 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_heard_from(
    engine: *const VoidEngine,
    fingerprint: *const u8,
) -> i32 {
    if engine.is_null() || fingerprint.is_null() {
        return -1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let mut fp = [0u8; 32];
        std::ptr::copy_nonoverlapping(fingerprint, fp.as_mut_ptr(), 32);
        let Ok(guard) = (*engine).inner.lock() else {
            return -1;
        };
        i32::from(guard.has_heard_from(&fp))
    }))
    .unwrap_or(-1)
}

/// Stop waiting for an invitation the user opened.
///
/// # Safety
/// `engine` must be valid and `fetch_id` must point to 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_cancel_fetch(
    engine: *mut VoidEngine,
    fetch_id: *const u8,
) -> VoidStatus {
    if engine.is_null() || fetch_id.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let mut id: QueueId = [0u8; 16];
        std::ptr::copy_nonoverlapping(fetch_id, id.as_mut_ptr(), 16);
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        if guard.cancel_fetch(&id) {
            VoidStatus::Ok
        } else {
            VoidStatus::Failed
        }
    })
}

/// Where one of the user's own outstanding invitations stands: how many of
/// its records are still waiting to be parked on the relay (0 means whoever
/// opens it can collect it now), or -1 once it has been accepted, has
/// expired, or was cancelled.
///
/// # Safety
/// `engine` must be valid and `invite_id` must point to 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_invite_status(
    engine: *const VoidEngine,
    invite_id: *const u8,
) -> i32 {
    if engine.is_null() || invite_id.is_null() {
        return -1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let mut id: QueueId = [0u8; 16];
        std::ptr::copy_nonoverlapping(invite_id, id.as_mut_ptr(), 16);
        let Ok(guard) = (*engine).inner.lock() else {
            return -1;
        };
        match guard.invite_upload_remaining(&id) {
            Some(remaining) => i32::try_from(remaining).unwrap_or(i32::MAX),
            None => -1,
        }
    }))
    .unwrap_or(-1)
}

/// The link of one of the user's own outstanding invitations, so the app can
/// show its code again. Empty once it is no longer outstanding.
///
/// # Safety
/// `engine` must be valid and `invite_id` must point to 16 readable bytes.
/// Free the result with [`void_free_bytes`].
#[no_mangle]
pub unsafe extern "C" fn void_engine_invite_link(
    engine: *const VoidEngine,
    invite_id: *const u8,
) -> VoidBytes {
    if engine.is_null() || invite_id.is_null() {
        return VoidBytes::empty();
    }
    guard_bytes(|| {
        let mut id: QueueId = [0u8; 16];
        std::ptr::copy_nonoverlapping(invite_id, id.as_mut_ptr(), 16);
        let Ok(guard) = (*engine).inner.lock() else {
            return VoidBytes::empty();
        };
        match guard.invite_link(&id) {
            Some(link) => VoidBytes::from_vec(link.as_bytes().to_vec()),
            None => VoidBytes::empty(),
        }
    })
}

/// Change the name this device shows for a contact. Never transmitted.
///
/// # Safety
/// `engine` must be valid, `fingerprint` must point to 32 readable bytes, and
/// `name` must be a valid NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn void_engine_rename_contact(
    engine: *mut VoidEngine,
    fingerprint: *const u8,
    name: *const c_char,
) -> VoidStatus {
    if engine.is_null() || fingerprint.is_null() || name.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(name) = CStr::from_ptr(name).to_str() else {
            return VoidStatus::BadArgument;
        };
        let mut fp = [0u8; 32];
        std::ptr::copy_nonoverlapping(fingerprint, fp.as_mut_ptr(), 32);
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.rename_contact(&fp, name) {
            Ok(()) => VoidStatus::Ok,
            Err(e) => client_status(e),
        }
    })
}

/// The name the user puts on invitations they make (empty until they choose
/// one). Stored in the encrypted database, not the platform's preferences.
///
/// # Safety
/// `engine` must be valid. Free the result with [`void_free_bytes`].
#[no_mangle]
pub unsafe extern "C" fn void_engine_invite_name(engine: *const VoidEngine) -> VoidBytes {
    if engine.is_null() {
        return VoidBytes::empty();
    }
    guard_bytes(|| {
        let Ok(guard) = (*engine).inner.lock() else {
            return VoidBytes::empty();
        };
        VoidBytes::from_vec(guard.settings().invite_name.as_bytes().to_vec())
    })
}

/// Set the name the user puts on invitations they make.
///
/// # Safety
/// `engine` must be valid and `name` a valid NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn void_engine_set_invite_name(
    engine: *mut VoidEngine,
    name: *const c_char,
) -> VoidStatus {
    if engine.is_null() || name.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(name) = CStr::from_ptr(name).to_str() else {
            return VoidStatus::BadArgument;
        };
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        guard.set_invite_name(name);
        VoidStatus::Ok
    })
}

/// Whether the user has been through the "what Void does and does not
/// protect" screen (FR-UI-05) on this device. Persisted, so onboarding is not
/// repeated at every launch.
///
/// # Safety
/// `engine` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_engine_protection_acknowledged(engine: *const VoidEngine) -> bool {
    if engine.is_null() {
        return false;
    }
    catch_unwind(AssertUnwindSafe(|| {
        (*engine)
            .inner
            .lock()
            .map(|g| g.settings().protection_screen_acknowledged)
            .unwrap_or(false)
    }))
    .unwrap_or(false)
}

/// Record that the user has been through the protection screen.
///
/// # Safety
/// `engine` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_engine_acknowledge_protection(engine: *mut VoidEngine) -> VoidStatus {
    if engine.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        let mut settings = guard.settings().clone();
        settings.protection_screen_acknowledged = true;
        guard.set_settings(settings);
        VoidStatus::Ok
    })
}

/// The status a failed engine call reports across the boundary.
fn client_status(e: void_client::ClientError) -> VoidStatus {
    use void_client::ClientError as E;
    match e {
        E::TorUnavailable => VoidStatus::Offline,
        E::ContactKeyChanged => VoidStatus::KeyChanged,
        E::Storage => VoidStatus::Locked,
        E::InviteExpired => VoidStatus::Expired,
        E::AlreadyConnected => VoidStatus::AlreadyConnected,
        E::OwnInvite => VoidStatus::OwnInvite,
        E::WrongRelay => VoidStatus::WrongRelay,
        E::InvalidInvite => VoidStatus::BadArgument,
        E::NotInGroup => VoidStatus::NotInGroup,
        E::GroupTooLarge => VoidStatus::TooLarge,
        E::CallFull => VoidStatus::TooLarge,
        E::Blocked => VoidStatus::Blocked,
        E::BadPassphrase => VoidStatus::BadPassphrase,
        _ => VoidStatus::Failed,
    }
}

/// Send a message. Queues it; transmission happens on the scheduler's own
/// timing (FR-MSG-06) via [`void_engine_tick`].
///
/// # Safety
/// `engine` must be valid. `fingerprint` must be valid for 32 bytes. `text`
/// must be a valid, NUL-terminated UTF-8 string. `out_message_id` must be a
/// valid output pointer.
#[no_mangle]
pub unsafe extern "C" fn void_engine_send(
    engine: *mut VoidEngine,
    fingerprint: *const u8,
    text: *const c_char,
    now: u64,
    out_message_id: *mut u64,
) -> VoidStatus {
    if engine.is_null() || fingerprint.is_null() || text.is_null() || out_message_id.is_null() {
        return VoidStatus::BadArgument;
    }
    if !plausible_seconds(now) {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(text) = CStr::from_ptr(text).to_str() else {
            return VoidStatus::BadArgument;
        };
        let mut fp = [0u8; 32];
        std::ptr::copy_nonoverlapping(fingerprint, fp.as_mut_ptr(), 32);
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.send(&fp, text, now) {
            Ok(id) => {
                *out_message_id = id;
                VoidStatus::Ok
            }
            Err(e) => client_status(e),
        }
    })
}

/// What one [`void_engine_tick`] call did. Mirrors `void_client::engine::TickOutcome`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VoidTickOutcome {
    /// Nothing due yet.
    Waiting = 0,
    /// Cover traffic emitted.
    SentPadding = 1,
    /// A real record was deposited.
    Deposited = 2,
    /// The relay refused the deposit; it stays queued.
    Refused = 3,
    /// Records were collected — see `out_messages`.
    Retrieved = 4,
    /// The transport is unavailable (FR-TRANS-05: queued, not dropped).
    Offline = 5,
}

fn encode_received_messages(messages: &[void_client::engine::ReceivedMessage]) -> Vec<u8> {
    let mut out = Vec::new();
    for m in messages {
        out.extend_from_slice(&m.contact_fingerprint);
        let text_bytes = m.text.as_bytes();
        out.extend_from_slice(&(text_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(text_bytes);
    }
    out
}

/// Advance the scheduler by one tick (FR-MSG-06). Call this on a regular
/// timer — every [`void_record_size`]-scale interval the platform's
/// background-execution budget allows — while the app can run.
///
/// `out_messages` is populated only when the returned outcome is `Retrieved`:
/// repeated `(fingerprint: 32 bytes, u32 LE text length, UTF-8 text)`.
/// Otherwise it is left empty.
///
/// # Safety
/// `engine` must be valid. `out_outcome` and `out_messages` must be valid
/// output pointers.
#[no_mangle]
pub unsafe extern "C" fn void_engine_tick(
    engine: *mut VoidEngine,
    now_ms: u64,
    out_outcome: *mut VoidTickOutcome,
    out_messages: *mut VoidBytes,
) -> VoidStatus {
    if engine.is_null() || out_outcome.is_null() || out_messages.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        *out_messages = VoidBytes::empty();
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.tick(now_ms) {
            Ok(TickOutcome::Waiting(_)) => {
                *out_outcome = VoidTickOutcome::Waiting;
                VoidStatus::Ok
            }
            Ok(TickOutcome::SentPadding) => {
                *out_outcome = VoidTickOutcome::SentPadding;
                VoidStatus::Ok
            }
            Ok(TickOutcome::Deposited(_)) => {
                *out_outcome = VoidTickOutcome::Deposited;
                VoidStatus::Ok
            }
            Ok(TickOutcome::Refused(_)) => {
                *out_outcome = VoidTickOutcome::Refused;
                VoidStatus::Ok
            }
            Ok(TickOutcome::Retrieved(messages)) => {
                *out_outcome = VoidTickOutcome::Retrieved;
                *out_messages = VoidBytes::from_vec(encode_received_messages(&messages));
                for m in &messages {
                    if let Some(a) = &m.attachment {
                        (*engine).remember_attachment(a, m.author.is_none());
                    }
                }
                // The retention sweep runs in the retrieval slot; files whose
                // messages it just deleted go too, at most every ten minutes.
                let now = now_ms / 1000;
                let last = (*engine)
                    .last_attachment_sweep
                    .load(std::sync::atomic::Ordering::Relaxed);
                if now.saturating_sub(last) >= ATTACHMENT_SWEEP_SECONDS {
                    (*engine)
                        .last_attachment_sweep
                        .store(now, std::sync::atomic::Ordering::Relaxed);
                    let referenced = guard.attachment_ids();
                    drop(guard);
                    remove_unreferenced(&*engine, &referenced);
                }
                VoidStatus::Ok
            }
            Ok(TickOutcome::Offline) => {
                *out_outcome = VoidTickOutcome::Offline;
                VoidStatus::Ok
            }
            Err(_) => {
                *out_outcome = VoidTickOutcome::Offline;
                VoidStatus::Offline
            }
        }
    })
}

/// The contact list, for the conversation list screen.
///
/// Encoding: repeated `(fingerprint: 32 bytes, trust: u8 — 0 unverified,
/// 1 verified, 2 key-changed, u16 LE name length, UTF-8 name, u8 timer — the
/// disappearing-message timer's code, 0 off, 1 an hour, 2 a day, 3 a week,
/// 4 thirty days — and u8 flags: bit 0 set for a contact restored from a
/// recovery file who has not reconnected, with whom nothing can be sent yet
/// (D-047))`.
///
/// # Safety
/// `engine` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_engine_contacts(engine: *const VoidEngine) -> VoidBytes {
    if engine.is_null() {
        return VoidBytes::empty();
    }
    guard_bytes(|| {
        let Ok(guard) = (*engine).inner.lock() else {
            return VoidBytes::empty();
        };
        let mut out = Vec::new();
        let listed = guard
            .contacts()
            .into_iter()
            .map(|c| (c, false))
            .chain(guard.dormant_contacts().into_iter().map(|c| (c, true)));
        for (c, dormant) in listed {
            out.extend_from_slice(&c.fingerprint());
            let trust_byte = match c.trust {
                void_store::model::TrustState::Unverified => 0u8,
                void_store::model::TrustState::Verified => 1u8,
                void_store::model::TrustState::KeyChanged => 2u8,
            };
            out.push(trust_byte);
            let name_bytes = c.local_name.as_bytes();
            out.extend_from_slice(&(name_bytes.len().min(u16::MAX as usize) as u16).to_le_bytes());
            out.extend_from_slice(&name_bytes[..name_bytes.len().min(u16::MAX as usize)]);
            out.push(c.timer.to_byte());
            out.push(u8::from(dormant));
        }
        VoidBytes::from_vec(out)
    })
}

/// The groups this device knows (D-035), those the user has left included.
///
/// Encoding: repeated
///
/// ```text
///   raw(id : 32)
///   u8(flags)            bit 0: the user is still in it; bit 1: the user
///                        is its admin, so can rename it and change members
///   u16 LE(name_len) || raw(name)
///   u8(member_count), then for each member:
///     raw(fingerprint : 32)
///     u8(contact)        1 if they are one of the user's contacts
///     u16 LE(name_len) || raw(name)   what to call them; "You" for the user
/// ```
///
/// The admin is always the first member.
///
/// # Safety
/// `engine` must be valid. Free the result with [`void_free_bytes`].
#[no_mangle]
pub unsafe extern "C" fn void_engine_groups(engine: *const VoidEngine) -> VoidBytes {
    if engine.is_null() {
        return VoidBytes::empty();
    }
    guard_bytes(|| {
        let Ok(guard) = (*engine).inner.lock() else {
            return VoidBytes::empty();
        };
        let me = guard.fingerprint();
        let mut out = Vec::new();
        for g in guard.groups() {
            out.extend_from_slice(&g.id);
            out.push(u8::from(g.active) | (u8::from(g.admin == me) << 1));
            push_str16(&mut out, &g.name);
            let mut members: Vec<&void_proto::group::Member> = g.members.iter().collect();
            members.sort_by_key(|m| m.fingerprint != g.admin);
            out.push(u8::try_from(members.len()).unwrap_or(u8::MAX));
            for m in members {
                out.extend_from_slice(&m.fingerprint);
                out.push(u8::from(guard.contact(&m.fingerprint).is_some()));
                push_str16(&mut out, &guard.member_name(g, &m.fingerprint));
            }
        }
        VoidBytes::from_vec(out)
    })
}

fn push_str16(out: &mut Vec<u8>, s: &str) {
    let s = void_proto::group::truncate(s, u16::MAX as usize);
    out.extend_from_slice(&(s.len() as u16).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

/// `count` fingerprints of 32 bytes each, from `members`.
///
/// # Safety
/// `members` must be valid for `count * 32` bytes, or null with `count == 0`.
unsafe fn fingerprints(members: *const u8, count: usize) -> Option<Vec<[u8; 32]>> {
    let bytes = slice_from(members, count.checked_mul(32)?)?;
    Some(
        bytes
            .chunks_exact(32)
            .map(|c| c.try_into().expect("32 bytes"))
            .collect(),
    )
}

/// Make a group of the user and `count` contacts, whose fingerprints are
/// packed one after another at `members`. The user is its admin. Writes the
/// new group's 32-byte id to `out_id`; the group's messages are then sent and
/// listed under that id, exactly as a contact's are under their fingerprint.
///
/// `TooLarge` past `void_proto::group::MAX_MEMBERS` members, `Failed` if one
/// of them is not a contact.
///
/// # Safety
/// `engine` must be valid; `name` NUL-terminated UTF-8; `members` valid for
/// `count * 32` bytes; `out_id` writable for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_create_group(
    engine: *mut VoidEngine,
    name: *const c_char,
    members: *const u8,
    count: usize,
    now: u64,
    out_id: *mut u8,
) -> VoidStatus {
    if engine.is_null() || name.is_null() || out_id.is_null() || !plausible_seconds(now) {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(name) = CStr::from_ptr(name).to_str() else {
            return VoidStatus::BadArgument;
        };
        let Some(members) = fingerprints(members, count) else {
            return VoidStatus::BadArgument;
        };
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.create_group(name, &members, now) {
            Ok(id) => {
                std::ptr::copy_nonoverlapping(id.as_ptr(), out_id, 32);
                VoidStatus::Ok
            }
            Err(e) => client_status(e),
        }
    })
}

/// Set who is in a group the user made: `members` is everyone but the user.
/// Those added and those removed are told. `NotInGroup` if the user is not
/// the group's admin or has left it.
///
/// # Safety
/// `engine` must be valid; `id` 32 readable bytes; `members` valid for
/// `count * 32` bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_set_group_members(
    engine: *mut VoidEngine,
    id: *const u8,
    members: *const u8,
    count: usize,
    now: u64,
) -> VoidStatus {
    if engine.is_null() || id.is_null() || !plausible_seconds(now) {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let mut group = [0u8; 32];
        std::ptr::copy_nonoverlapping(id, group.as_mut_ptr(), 32);
        let Some(members) = fingerprints(members, count) else {
            return VoidStatus::BadArgument;
        };
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.set_group_members(&group, &members, now) {
            Ok(()) => VoidStatus::Ok,
            Err(e) => client_status(e),
        }
    })
}

/// Rename a group the user made. `NotInGroup` if they did not make it.
///
/// # Safety
/// `engine` must be valid; `id` 32 readable bytes; `name` NUL-terminated
/// UTF-8.
#[no_mangle]
pub unsafe extern "C" fn void_engine_rename_group(
    engine: *mut VoidEngine,
    id: *const u8,
    name: *const c_char,
    now: u64,
) -> VoidStatus {
    if engine.is_null() || id.is_null() || name.is_null() || !plausible_seconds(now) {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let mut group = [0u8; 32];
        std::ptr::copy_nonoverlapping(id, group.as_mut_ptr(), 32);
        let Ok(name) = CStr::from_ptr(name).to_str() else {
            return VoidStatus::BadArgument;
        };
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.rename_group(&group, name, now) {
            Ok(()) => VoidStatus::Ok,
            Err(e) => client_status(e),
        }
    })
}

/// Leave a group. For its admin, this closes it for everyone. The history
/// stays on this device until retention removes it.
///
/// # Safety
/// `engine` must be valid; `id` 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_leave_group(
    engine: *mut VoidEngine,
    id: *const u8,
    now: u64,
) -> VoidStatus {
    if engine.is_null() || id.is_null() || !plausible_seconds(now) {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let mut group = [0u8; 32];
        std::ptr::copy_nonoverlapping(id, group.as_mut_ptr(), 32);
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.leave_group(&group, now) {
            Ok(()) => VoidStatus::Ok,
            Err(e) => client_status(e),
        }
    })
}

/// Mark a contact verified after comparing security codes (FR-DISC-04).
///
/// # Safety
/// `engine` must be valid. `fingerprint` must be valid for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_mark_verified(
    engine: *mut VoidEngine,
    fingerprint: *const u8,
) -> VoidStatus {
    if engine.is_null() || fingerprint.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let mut fp = [0u8; 32];
        std::ptr::copy_nonoverlapping(fingerprint, fp.as_mut_ptr(), 32);
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.mark_verified(&fp) {
            Ok(()) => VoidStatus::Ok,
            Err(_) => VoidStatus::Failed,
        }
    })
}

/// Acknowledge a contact's identity key change (FR-DISC-05). Unblocks
/// sending; drops back to unverified, never straight to verified.
///
/// # Safety
/// `engine` must be valid. `fingerprint` must be valid for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_acknowledge_key_change(
    engine: *mut VoidEngine,
    fingerprint: *const u8,
) -> VoidStatus {
    if engine.is_null() || fingerprint.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let mut fp = [0u8; 32];
        std::ptr::copy_nonoverlapping(fingerprint, fp.as_mut_ptr(), 32);
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.acknowledge_key_change(&fp) {
            Ok(()) => VoidStatus::Ok,
            Err(_) => VoidStatus::Failed,
        }
    })
}

/// Revoke a contact (FR-ABUSE-02).
///
/// # Safety
/// `engine` must be valid. `fingerprint` must be valid for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_revoke_contact(
    engine: *mut VoidEngine,
    fingerprint: *const u8,
) -> VoidStatus {
    if engine.is_null() || fingerprint.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let mut fp = [0u8; 32];
        std::ptr::copy_nonoverlapping(fingerprint, fp.as_mut_ptr(), 32);
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.revoke_contact(&fp) {
            Ok(()) => VoidStatus::Ok,
            Err(_) => VoidStatus::Failed,
        }
    })
}

// --- managing contacts and protections (D-047) ---------------------------------

/// Remove a contact (FR-ABUSE-02). Their sessions and mailboxes are
/// forgotten and they are not told; with `delete_history`, every message with
/// them and the picture they sent go too.
///
/// # Safety
/// `engine` must be valid. `fingerprint` must be valid for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_remove_contact(
    engine: *mut VoidEngine,
    fingerprint: *const u8,
    delete_history: bool,
) -> VoidStatus {
    if engine.is_null() || fingerprint.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let mut fp = [0u8; 32];
        std::ptr::copy_nonoverlapping(fingerprint, fp.as_mut_ptr(), 32);
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.remove_contact(&fp, delete_history) {
            Ok(()) => VoidStatus::Ok,
            Err(e) => client_status(e),
        }
    })
}

/// Block a contact: remove them as [`void_engine_remove_contact`] does, and
/// refuse every handshake from their identity from now on.
///
/// # Safety
/// `engine` must be valid. `fingerprint` must be valid for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_block_contact(
    engine: *mut VoidEngine,
    fingerprint: *const u8,
    delete_history: bool,
    now: u64,
) -> VoidStatus {
    if engine.is_null() || fingerprint.is_null() || !plausible_seconds(now) {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let mut fp = [0u8; 32];
        std::ptr::copy_nonoverlapping(fingerprint, fp.as_mut_ptr(), 32);
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.block_contact(&fp, delete_history, now) {
            Ok(()) => VoidStatus::Ok,
            Err(e) => client_status(e),
        }
    })
}

/// Stop blocking someone.
///
/// # Safety
/// `engine` must be valid. `fingerprint` must be valid for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_unblock_contact(
    engine: *mut VoidEngine,
    fingerprint: *const u8,
) -> VoidStatus {
    if engine.is_null() || fingerprint.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let mut fp = [0u8; 32];
        std::ptr::copy_nonoverlapping(fingerprint, fp.as_mut_ptr(), 32);
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.unblock_contact(&fp) {
            Ok(()) => VoidStatus::Ok,
            Err(e) => client_status(e),
        }
    })
}

/// Everyone the user blocked: repeated `(fingerprint: 32 bytes, u64 LE
/// blocked_at, u16 LE name length, UTF-8 name)`.
///
/// # Safety
/// `engine` must be valid. Free the result with [`void_free_bytes`].
#[no_mangle]
pub unsafe extern "C" fn void_engine_blocked_contacts(engine: *const VoidEngine) -> VoidBytes {
    if engine.is_null() {
        return VoidBytes::empty();
    }
    guard_bytes(|| {
        let Ok(guard) = (*engine).inner.lock() else {
            return VoidBytes::empty();
        };
        let mut out = Vec::new();
        for b in guard.blocked_contacts() {
            out.extend_from_slice(&b.fingerprint);
            out.extend_from_slice(&b.blocked_at.to_le_bytes());
            push_str16(&mut out, &b.name);
        }
        VoidBytes::from_vec(out)
    })
}

/// How long this phone keeps messages: 1 = a day, 2 = a week, 3 = thirty
/// days (the default), 4 = a year, 5 = until deleted. Shortening it applies
/// to messages already here, counted from when each was sent or arrived.
///
/// # Safety
/// `engine` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_engine_set_retention(
    engine: *mut VoidEngine,
    code: u8,
    now: u64,
) -> VoidStatus {
    if engine.is_null() || !(1..=5).contains(&code) || !plausible_seconds(now) {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        let policy = void_store::retention::RetentionPolicy::from_byte(code);
        match guard.set_retention(policy, now) {
            Ok(_) => VoidStatus::Ok,
            Err(e) => client_status(e),
        }
    })
}

/// The history setting in force, as [`void_engine_set_retention`]'s codes.
///
/// # Safety
/// `engine` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_engine_retention(engine: *const VoidEngine) -> u8 {
    if engine.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| match (*engine).inner.lock() {
        Ok(guard) => guard.retention().to_byte(),
        Err(_) => 0,
    }))
    .unwrap_or(0)
}

/// Set a conversation's disappearing-message timer for both people in it:
/// 0 off, 1 an hour, 2 a day, 3 a week, 4 thirty days. The contact is told.
///
/// # Safety
/// `engine` must be valid. `fingerprint` must be valid for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_set_disappearing_timer(
    engine: *mut VoidEngine,
    fingerprint: *const u8,
    code: u8,
    now: u64,
) -> VoidStatus {
    if engine.is_null() || fingerprint.is_null() || !plausible_seconds(now) {
        return VoidStatus::BadArgument;
    }
    let Some(timer) = void_store::retention::DisappearingTimer::from_byte(code) else {
        return VoidStatus::BadArgument;
    };
    guard(|| {
        let mut fp = [0u8; 32];
        std::ptr::copy_nonoverlapping(fingerprint, fp.as_mut_ptr(), 32);
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.set_disappearing_timer(&fp, timer, now) {
            Ok(()) => VoidStatus::Ok,
            Err(e) => client_status(e),
        }
    })
}

/// Mark everything received from a contact as read (D-051), and send them a
/// read receipt if this user allows them. Call when the conversation is on
/// screen with the app in front. Returns how many messages changed, or -1.
///
/// # Safety
/// `engine` must be valid. `fingerprint` must be valid for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_mark_read(
    engine: *mut VoidEngine,
    fingerprint: *const u8,
) -> i32 {
    if engine.is_null() || fingerprint.is_null() {
        return -1;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let mut fp = [0u8; 32];
        std::ptr::copy_nonoverlapping(fingerprint, fp.as_mut_ptr(), 32);
        let Ok(mut guard) = (*engine).inner.lock() else {
            return -1;
        };
        match guard.mark_read(&fp) {
            Ok(n) => i32::try_from(n).unwrap_or(i32::MAX),
            Err(_) => -1,
        }
    }))
    .unwrap_or(-1)
}

/// Whether this user sends and sees read receipts (D-051).
///
/// # Safety
/// `engine` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_engine_read_receipts(engine: *const VoidEngine) -> bool {
    if engine.is_null() {
        return false;
    }
    catch_unwind(AssertUnwindSafe(|| match (*engine).inner.lock() {
        Ok(guard) => guard.read_receipts(),
        Err(_) => false,
    }))
    .unwrap_or(false)
}

/// Turn read receipts on or off (D-051). Delivered receipts are unaffected.
///
/// # Safety
/// `engine` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_engine_set_read_receipts(
    engine: *mut VoidEngine,
    on: bool,
) -> VoidStatus {
    if engine.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        guard.set_read_receipts(on);
        VoidStatus::Ok
    })
}

/// Hand the engine this phone's push tokens (D-052): `alert` from
/// `registerForRemoteNotifications`, `voip` from PushKit (may be empty), and
/// whether they are for Apple's production service. An empty `alert` turns
/// pushes off. The engine registers with the relay on its next tick.
///
/// # Safety
/// `engine` must be valid. `alert` must be valid for `alert_len` bytes, and
/// `voip` for `voip_len`; either may be null with length zero.
#[no_mangle]
pub unsafe extern "C" fn void_engine_set_push_tokens(
    engine: *mut VoidEngine,
    alert: *const u8,
    alert_len: usize,
    voip: *const u8,
    voip_len: usize,
    production: bool,
) -> VoidStatus {
    if engine.is_null()
        || (alert.is_null() && alert_len != 0)
        || (voip.is_null() && voip_len != 0)
        || alert_len > void_proto::push::MAX_TOKEN_LEN
        || voip_len > void_proto::push::MAX_TOKEN_LEN
    {
        return VoidStatus::BadArgument;
    }
    let alert = if alert_len == 0 {
        &[][..]
    } else {
        core::slice::from_raw_parts(alert, alert_len)
    };
    let voip = if voip_len == 0 {
        &[][..]
    } else {
        core::slice::from_raw_parts(voip, voip_len)
    };
    guard(|| {
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        guard.set_push_tokens(alert, voip, production);
        VoidStatus::Ok
    })
}

/// Whether the relay has this phone's current push registration.
///
/// # Safety
/// `engine` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_engine_push_registered(engine: *const VoidEngine) -> bool {
    if engine.is_null() {
        return false;
    }
    catch_unwind(AssertUnwindSafe(|| match (*engine).inner.lock() {
        Ok(guard) => guard.push_registered(),
        Err(_) => false,
    }))
    .unwrap_or(false)
}

/// Set the PIN Void asks for when it opens and when it returns, and
/// optionally a duress PIN (`duress` null with length 0 for none). Only
/// Argon2id hashes are kept, in the encrypted database. Takes about a second:
/// call it off the main thread. `Failed` if the two PINs are the same.
///
/// # Safety
/// `engine` must be valid. `unlock` must be valid for `unlock_len` bytes;
/// `duress` likewise, or null with length zero.
#[no_mangle]
pub unsafe extern "C" fn void_engine_set_pin(
    engine: *mut VoidEngine,
    unlock: *const u8,
    unlock_len: usize,
    duress: *const u8,
    duress_len: usize,
) -> VoidStatus {
    if engine.is_null() || unlock_len == 0 {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Some(unlock) = slice_from(unlock, unlock_len) else {
            return VoidStatus::BadArgument;
        };
        let duress = if duress_len == 0 {
            None
        } else {
            match slice_from(duress, duress_len) {
                Some(d) => Some(d),
                None => return VoidStatus::BadArgument,
            }
        };
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.set_pin(unlock, duress) {
            Ok(()) => VoidStatus::Ok,
            Err(e) => client_status(e),
        }
    })
}

/// Turn the PIN off, and the duress PIN with it.
///
/// # Safety
/// `engine` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_engine_clear_pin(engine: *mut VoidEngine) -> VoidStatus {
    if engine.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.clear_pin() {
            Ok(()) => VoidStatus::Ok,
            Err(e) => client_status(e),
        }
    })
}

/// Whether a PIN is set (bit 0) and a duress PIN with it (bit 1). For the
/// settings screen; the lock screen must look the same either way.
///
/// # Safety
/// `engine` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_engine_pin_state(engine: *const VoidEngine) -> u8 {
    if engine.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| match (*engine).inner.lock() {
        Ok(guard) => u8::from(guard.has_pin()) | (u8::from(guard.has_duress_pin()) << 1),
        Err(_) => 0,
    }))
    .unwrap_or(0)
}

/// Classify a PIN entered at Void's lock screen. With no PIN set the answer
/// is `Wrong`. Takes the same time — about a second — whatever the PIN is,
/// and does the work outside the engine's lock, so messages keep moving
/// while it runs. On `Duress` the platform destroys its vault key and then
/// calls [`void_engine_duress_destroy`] (D-017).
///
/// # Safety
/// `engine` must be valid. `pin` must be valid for `pin_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_check_pin(
    engine: *const VoidEngine,
    pin: *const u8,
    pin_len: usize,
) -> VoidPinOutcome {
    if engine.is_null() {
        return VoidPinOutcome::Error;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(pin) = slice_from(pin, pin_len) else {
            return VoidPinOutcome::Error;
        };
        let stored = match (*engine).inner.lock() {
            Ok(guard) => guard.pin_verifier_bytes(),
            Err(_) => return VoidPinOutcome::Error,
        };
        let Some(stored) = stored else {
            return VoidPinOutcome::Wrong;
        };
        let Ok(verifier) = void_store::vault::PinVerifier::decode(&stored) else {
            return VoidPinOutcome::Error;
        };
        match verifier.check(pin) {
            Ok(void_store::vault::PinOutcome::Unlock) => VoidPinOutcome::Unlock,
            Ok(void_store::vault::PinOutcome::Duress) => VoidPinOutcome::Duress,
            Ok(void_store::vault::PinOutcome::Wrong) => VoidPinOutcome::Wrong,
            Err(_) => VoidPinOutcome::Error,
        }
    }))
    .unwrap_or(VoidPinOutcome::Error)
}

/// A recovery file: this identity, its contacts and settings, and with
/// `include_messages` its history, sealed under `passphrase` (Argon2id at
/// 256 MiB). No session goes in it. The key derivation — a second or two —
/// runs outside the engine's lock. The platform must show the storage
/// warning ([`void_text_export_storage_warning`]) before handing the file
/// to the share sheet.
///
/// # Safety
/// `engine` must be valid. `passphrase` must be valid for `passphrase_len`
/// bytes. `out` must be a valid output pointer; free it with
/// [`void_free_bytes`].
#[no_mangle]
pub unsafe extern "C" fn void_engine_export(
    engine: *const VoidEngine,
    passphrase: *const u8,
    passphrase_len: usize,
    include_messages: bool,
    out: *mut VoidBytes,
) -> VoidStatus {
    if engine.is_null() || out.is_null() || passphrase_len == 0 {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        *out = VoidBytes::empty();
        let Some(passphrase) = slice_from(passphrase, passphrase_len) else {
            return VoidStatus::BadArgument;
        };
        let payload = {
            let Ok(guard) = (*engine).inner.lock() else {
                return VoidStatus::Internal;
            };
            match guard.export_payload(include_messages) {
                Ok(p) => p,
                Err(e) => return client_status(e),
            }
        };
        match void_store::export::create(&payload, passphrase) {
            Ok(archive) => {
                *out = VoidBytes::from_vec(archive);
                VoidStatus::Ok
            }
            Err(_) => VoidStatus::Failed,
        }
    })
}

/// Replace a phone's fresh, unused Void with one restored from a recovery
/// file: the same identity, its contacts waiting to reconnect, its history.
///
/// Only over a Void nobody has used: if the database in `data_dir` holds a
/// contact, a group, a message or an invitation, this refuses (`Failed`) and
/// changes nothing. The caller frees its own engine for that directory first.
/// `BadPassphrase` for a wrong passphrase or a damaged file. Arguments as for
/// [`void_engine_open`].
///
/// # Safety
/// As [`void_engine_open`]; `archive` and `passphrase` must be valid for
/// their lengths.
#[no_mangle]
pub unsafe extern "C" fn void_engine_import(
    data_dir: *const c_char,
    kek: *const u8,
    backing: VoidVaultBacking,
    archive: *const u8,
    archive_len: usize,
    passphrase: *const u8,
    passphrase_len: usize,
    now_ms: u64,
    out: *mut *mut VoidEngine,
) -> VoidStatus {
    if data_dir.is_null() || kek.is_null() || out.is_null() || passphrase_len == 0 {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let (Some(archive), Some(passphrase)) = (
            slice_from(archive, archive_len),
            slice_from(passphrase, passphrase_len),
        ) else {
            return VoidStatus::BadArgument;
        };
        let Ok(dir) = CStr::from_ptr(data_dir).to_str() else {
            return VoidStatus::BadArgument;
        };
        let dir = std::path::Path::new(dir);
        if create_private_dir(dir).is_err() {
            return VoidStatus::Failed;
        }
        let mut key = [0u8; 32];
        std::ptr::copy_nonoverlapping(kek, key.as_mut_ptr(), 32);
        let vault = void_store::vault::PlatformVault::new(key, backing.to_store());
        void_crypto::Zeroize::zeroize(&mut key);

        let path = dir.join(DATABASE_FILE);
        let existing = void_store::db::FileBackend::new(&path);
        if void_store::db::Backend::exists(&existing) {
            // Only a fresh Void may be replaced.
            let Ok(db) = void_store::db::Database::open(existing, &vault) else {
                return VoidStatus::Failed;
            };
            let unused = [
                void_store::db::Kind::Contact,
                void_store::db::Kind::Message,
                void_store::db::Kind::Group,
                void_store::db::Kind::Invite,
            ]
            .iter()
            .all(|k| db.list(*k).map(|r| r.is_empty()).unwrap_or(false));
            drop(db);
            if !unused {
                return VoidStatus::Failed;
            }
        }
        // Open the file before touching the old database: a wrong passphrase
        // must leave the fresh Void as it was.
        if void_store::export::open(archive, passphrase).is_err() {
            return VoidStatus::BadPassphrase;
        }
        if path.exists() && std::fs::remove_file(&path).is_err() {
            return VoidStatus::Failed;
        }
        let backend = void_store::db::FileBackend::new(&path);
        let Ok(db) =
            void_store::db::Database::create(backend, &vault, void_crypto::argon2::Params::DEFAULT)
        else {
            return VoidStatus::Failed;
        };
        let engine = match Engine::import_archive(
            archive,
            passphrase,
            Box::new(db),
            Box::new(void_client::transport::NullTransport::new()),
            SecurityMode::Enforcing,
            now_ms,
        ) {
            Ok(engine) => engine,
            Err(e) => return client_status(e),
        };
        let attachments = dir.join(ATTACHMENTS_DIR);
        if create_private_dir(&attachments).is_err() {
            return VoidStatus::Failed;
        }
        *out = Box::into_raw(Box::new(VoidEngine::new(engine, Some(attachments))));
        VoidStatus::Ok
    })
}

// --- identity and verification ----------------------------------------------

/// The local identity fingerprint, rendered as proquint words (FR-ID-03).
///
/// # Safety
/// `engine` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_fingerprint_words(engine: *const VoidEngine) -> VoidBytes {
    if engine.is_null() {
        return VoidBytes::empty();
    }
    guard_bytes(|| {
        let Ok(guard) = (*engine).inner.lock() else {
            return VoidBytes::empty();
        };
        VoidBytes::from_vec(fingerprint::to_words(&guard.fingerprint()).into_bytes())
    })
}

/// The local identity fingerprint, rendered as decimal groups.
///
/// # Safety
/// `engine` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_fingerprint_numbers(engine: *const VoidEngine) -> VoidBytes {
    if engine.is_null() {
        return VoidBytes::empty();
    }
    guard_bytes(|| {
        let Ok(guard) = (*engine).inner.lock() else {
            return VoidBytes::empty();
        };
        VoidBytes::from_vec(fingerprint::to_numbers(&guard.fingerprint()).into_bytes())
    })
}

/// Render an arbitrary 32-byte fingerprint as proquint words.
///
/// [`void_fingerprint_words`] only renders the local engine's own — this is
/// for a contact's, which the caller already holds as raw bytes from
/// [`void_engine_confirm_invite`], [`void_engine_take_contact_events`], or
/// [`void_engine_contacts`].
///
/// # Safety
/// `fingerprint` must be valid for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn void_fingerprint_render_words(fingerprint: *const u8) -> VoidBytes {
    if fingerprint.is_null() {
        return VoidBytes::empty();
    }
    guard_bytes(|| {
        let mut fp = [0u8; 32];
        std::ptr::copy_nonoverlapping(fingerprint, fp.as_mut_ptr(), 32);
        VoidBytes::from_vec(fingerprint::to_words(&fp).into_bytes())
    })
}

/// Compare a fingerprint the user typed or read aloud against a contact's.
///
/// Returns 1 on match, 0 on mismatch, negative on error. Comparison is constant
/// time and tolerant of formatting.
///
/// # Safety
/// Pointers must be valid for their lengths.
#[no_mangle]
pub unsafe extern "C" fn void_fingerprint_matches(
    expected: *const u8,
    expected_len: usize,
    input: *const u8,
    input_len: usize,
) -> c_int {
    let (Some(exp), Some(inp)) = (
        slice_from(expected, expected_len),
        slice_from(input, input_len),
    ) else {
        return -1;
    };
    if exp.len() != 32 {
        return -1;
    }
    let mut fp = [0u8; 32];
    fp.copy_from_slice(exp);
    let Ok(text) = std::str::from_utf8(inp) else {
        return -1;
    };
    catch_unwind(AssertUnwindSafe(|| {
        i32::from(fingerprint::verify_match(&fp, text))
    }))
    .unwrap_or(-1)
}

// --- required user-facing text ----------------------------------------------
//
// These strings are exported rather than duplicated in Swift and Kotlin so that
// the wording the PRD requires cannot drift between platforms. FR-STOR-04,
// FR-UI-04, FR-REC-01, and FR-REC-03 all specify text; a copy in three places
// is three chances for one of them to be softened.

/// The duress-destruction disclosure required by PRD §7.4.1.
#[no_mangle]
pub extern "C" fn void_text_duress_disclosure() -> VoidBytes {
    guard_bytes(|| VoidBytes::from_vec(DURESS_DISCLOSURE.as_bytes().to_vec()))
}

/// The confirmation phrase required by FR-UI-04.
#[no_mangle]
pub extern "C" fn void_text_duress_confirmation() -> VoidBytes {
    guard_bytes(|| VoidBytes::from_vec(DURESS_CONFIRMATION_PHRASE.as_bytes().to_vec()))
}

/// The device-loss warning required by FR-REC-01.
#[no_mangle]
pub extern "C" fn void_text_device_loss_warning() -> VoidBytes {
    guard_bytes(|| VoidBytes::from_vec(void_store::export::DEVICE_LOSS_WARNING.as_bytes().to_vec()))
}

/// The export storage warning required by FR-REC-03.
#[no_mangle]
pub extern "C" fn void_text_export_storage_warning() -> VoidBytes {
    guard_bytes(|| VoidBytes::from_vec(void_store::export::STORAGE_WARNING.as_bytes().to_vec()))
}

// --- platform hooks ----------------------------------------------------------

/// The platform's answer to "is this device's key storage hardware-backed?"
///
/// NFR-COMP-02 requires the difference between StrongBox and a software TEE be
/// surfaced in the UI rather than hidden, so the platform reports it here and
/// the UI renders `void_vault_backing_description`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VoidVaultBacking {
    /// iOS Secure Enclave.
    SecureEnclave = 0,
    /// Android StrongBox.
    StrongBox = 1,
    /// Android TEE without StrongBox. Weaker.
    Tee = 2,
    /// Software only. Not acceptable for a shipped client.
    Software = 3,
}

impl VoidVaultBacking {
    fn to_store(self) -> void_store::vault::VaultBacking {
        match self {
            VoidVaultBacking::SecureEnclave => void_store::vault::VaultBacking::SecureEnclave,
            VoidVaultBacking::StrongBox => void_store::vault::VaultBacking::StrongBox,
            VoidVaultBacking::Tee => void_store::vault::VaultBacking::TrustedExecutionEnvironment,
            VoidVaultBacking::Software => void_store::vault::VaultBacking::Software,
        }
    }
}

/// Plain-language description of what is protecting the keys.
#[no_mangle]
pub extern "C" fn void_vault_backing_description(backing: VoidVaultBacking) -> VoidBytes {
    guard_bytes(|| VoidBytes::from_vec(backing.to_store().user_description().as_bytes().to_vec()))
}

/// Byte-slice equality usable in a `const` assertion.
const fn bytes_equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// The protocol version this build speaks.
#[no_mangle]
pub extern "C" fn void_protocol_version() -> u16 {
    void_proto::PROTOCOL_VERSION
}

/// The fixed record size, so the platform layer can size its buffers.
#[no_mangle]
pub extern "C" fn void_record_size() -> usize {
    void_proto::record::RECORD_SIZE
}

/// A C string naming this build's protocol identifier, for the about screen.
///
/// # Safety
/// The returned pointer is static and must not be freed.
#[no_mangle]
pub extern "C" fn void_protocol_id() -> *const c_char {
    // A static, NUL-terminated string checked at compile time. Nothing is
    // allocated and there is nothing for the caller to free.
    const ID: &CStr = c"void/v5/pqxdh/x25519+mlkem1024/ed25519+mldsa87";
    // A literal, because a static C string needs its NUL; checked against the
    // core's constant at compile time, so this copy cannot drift the way
    // PROTOCOL.md's and `PROTOCOL_VERSION` had.
    const _: () = assert!(bytes_equal(
        ID.to_bytes(),
        void_proto::handshake::PROTOCOL_ID
    ));
    ID.as_ptr()
}

// --- attachments (D-032) -------------------------------------------------
//
// A file crosses this boundary as a path, never as key material. The platform
// writes the file it wants to send somewhere private (a photo re-encoded
// without its metadata, a document the user picked) and hands over the path;
// this crate seals it, chunk by chunk, into the attachments directory, and
// from then on the platform holds only an opaque handle and a 16-byte id. The
// token and key live in that handle and, once sent, in the encrypted database
// beside the message — which is why destroying the database's vault key
// destroys every file with it.
//
// The sealed copy kept here is the same ciphertext the relay holds: chunks
// sealed under the file's own key. Nothing is ever written in the clear
// except where the platform asks for it ([`void_engine_attachment_export`]),
// and the platform then owns that file.
//
// Uploading and downloading block for as long as the transfer takes — seconds
// to minutes — so call them on a background thread, never the engine's.
// [`void_attachment_progress`] can be read from any thread meanwhile.

/// How often, at most, sealed copies nothing points at any more are removed.
const ATTACHMENT_SWEEP_SECONDS: u64 = 10 * 60;

/// How old a sealed copy no message points at must be before it is removed.
/// A file just prepared is not in any message until its upload finishes.
const UNSENT_ATTACHMENT_GRACE_SECONDS: u64 = 2 * 60 * 60;

fn hex_id(id: &void_proto::attachment::BlobId) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(32);
    for b in id {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    s
}

fn parse_hex_id(s: &str) -> Option<void_proto::attachment::BlobId> {
    if s.len() != 32 {
        return None;
    }
    let mut id = [0u8; 16];
    for (i, pair) in s.as_bytes().chunks(2).enumerate() {
        let digit = |c: u8| (c as char).to_digit(16);
        id[i] = (digit(pair[0])? * 16 + digit(pair[1])?) as u8;
    }
    Some(id)
}

/// Where the sealed copy of an attachment lives once it is whole.
fn sealed_copy_path(
    dir: &std::path::Path,
    id: &void_proto::attachment::BlobId,
) -> std::path::PathBuf {
    dir.join(format!("{}.blob", hex_id(id)))
}

/// Where it lives while it is being written.
fn partial_copy_path(
    dir: &std::path::Path,
    id: &void_proto::attachment::BlobId,
) -> std::path::PathBuf {
    dir.join(format!("{}.part", hex_id(id)))
}

/// Remove sealed copies no stored message points at — their messages expired
/// (FR-STOR-04) — once they are older than [`UNSENT_ATTACHMENT_GRACE_SECONDS`].
fn remove_unreferenced(engine: &VoidEngine, referenced: &[void_proto::attachment::BlobId]) {
    if let Ok(mut cache) = engine.attachment_cache.lock() {
        cache.retain(|id, _| referenced.contains(id));
    }
    let Some(dir) = &engine.attachments else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let grace = std::time::Duration::from_secs(UNSENT_ATTACHMENT_GRACE_SECONDS);
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(id) = path
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(parse_hex_id)
        else {
            continue;
        };
        if referenced.contains(&id) {
            continue;
        }
        let old_enough = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age >= grace);
        if old_enough {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// [`remove_unreferenced`], fetching what is referenced from the engine.
fn sweep_attachments(engine: &VoidEngine) {
    let referenced = match engine.inner.lock() {
        Ok(guard) => guard.attachment_ids(),
        Err(_) => return,
    };
    remove_unreferenced(engine, &referenced);
}

/// One file, being sent or fetched. Holds its token and key; the platform
/// holds only this handle.
pub struct VoidAttachment {
    attachment: void_proto::attachment::Attachment,
    /// Received rather than sent, one to one: once fetched, the relay's copy
    /// is deleted. A group's file is not, since the other members still need
    /// it; it expires on the relay instead (D-035).
    incoming: bool,
    dir: std::path::PathBuf,
    progress: void_client::attachment::Progress,
}

impl VoidAttachment {
    fn sealed_copy(&self) -> std::path::PathBuf {
        sealed_copy_path(&self.dir, &self.attachment.blob_id())
    }

    fn has_whole_copy(&self) -> bool {
        let expected = u64::from(self.attachment.data_chunks())
            * void_proto::attachment::SEALED_CHUNK_LEN as u64;
        std::fs::metadata(self.sealed_copy()).is_ok_and(|m| m.len() == expected)
    }
}

fn transfer_status(e: void_client::ClientError) -> VoidStatus {
    use void_client::ClientError as E;
    match e {
        E::TorUnavailable => VoidStatus::Offline,
        E::Cancelled => VoidStatus::Cancelled,
        E::AttachmentUnavailable => VoidStatus::Expired,
        _ => VoidStatus::Failed,
    }
}

/// The largest file [`void_engine_prepare_attachment`] accepts, in bytes.
#[no_mangle]
pub extern "C" fn void_attachment_max_bytes() -> u64 {
    void_proto::attachment::MAX_ATTACHMENT_BYTES
}

/// Seal a file for sending: read `source_path`, seal it under a key made for
/// it alone into this engine's attachments directory, and return a handle to
/// upload and then send. The source file is only read; deleting it afterwards
/// is the platform's business.
///
/// `name` and `mime` are sanitised here — a single path component, a
/// `type/subtype` — and so is what the recipient decodes. `width` and
/// `height` may be zero. `caption` may be empty.
///
/// Returns `TooLarge` past [`void_attachment_max_bytes`], and `Failed` for an
/// engine opened without a data directory.
///
/// # Safety
/// `engine` must be valid; `source_path` NUL-terminated UTF-8; each pointer
/// and length pair valid for its length; `out` a valid output pointer. Free
/// the handle with [`void_attachment_free`].
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn void_engine_prepare_attachment(
    engine: *const VoidEngine,
    source_path: *const c_char,
    name: *const u8,
    name_len: usize,
    mime: *const u8,
    mime_len: usize,
    width: u16,
    height: u16,
    caption: *const u8,
    caption_len: usize,
    out: *mut *mut VoidAttachment,
) -> VoidStatus {
    if engine.is_null() || source_path.is_null() || out.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let (Some(name), Some(mime), Some(caption)) = (
            slice_from(name, name_len),
            slice_from(mime, mime_len),
            slice_from(caption, caption_len),
        ) else {
            return VoidStatus::BadArgument;
        };
        let (Ok(name), Ok(mime), Ok(caption), Ok(source)) = (
            std::str::from_utf8(name),
            std::str::from_utf8(mime),
            std::str::from_utf8(caption),
            CStr::from_ptr(source_path).to_str(),
        ) else {
            return VoidStatus::BadArgument;
        };
        let Some(dir) = (*engine).attachments.clone() else {
            return VoidStatus::Failed;
        };
        match seal_into(
            &dir,
            std::path::Path::new(source),
            name,
            mime,
            width,
            height,
            caption,
        ) {
            Ok(attachment) => {
                let handle = std::sync::Arc::new(VoidAttachment {
                    attachment,
                    incoming: false,
                    dir,
                    progress: void_client::attachment::Progress::new(),
                });
                *out = std::sync::Arc::into_raw(handle) as *mut VoidAttachment;
                VoidStatus::Ok
            }
            Err(status) => status,
        }
    })
}

/// Seal `source` chunk by chunk into `dir`, returning what describes it.
fn seal_into(
    dir: &std::path::Path,
    source: &std::path::Path,
    name: &str,
    mime: &str,
    width: u16,
    height: u16,
    caption: &str,
) -> Result<void_proto::attachment::Attachment, VoidStatus> {
    use std::io::{Read, Write};
    use void_proto::attachment::{
        seal_chunk, Attachment, AttachmentSecrets, CHUNK_LEN, MAX_ATTACHMENT_BYTES, MAX_CAPTION_LEN,
    };
    let size = std::fs::metadata(source)
        .map_err(|_| VoidStatus::BadArgument)?
        .len();
    if size > MAX_ATTACHMENT_BYTES {
        return Err(VoidStatus::TooLarge);
    }
    if caption.len() > MAX_CAPTION_LEN {
        return Err(VoidStatus::BadArgument);
    }
    let secrets = AttachmentSecrets::generate().map_err(|_| VoidStatus::Failed)?;
    let attachment = Attachment::new(&secrets, size, name, mime, width, height, caption)
        .map_err(|_| VoidStatus::BadArgument)?;
    let blob = attachment.blob_id();
    create_private_dir(dir).map_err(|_| VoidStatus::Failed)?;
    let partial = partial_copy_path(dir, &blob);

    let written = (|| -> std::io::Result<()> {
        let mut input = std::io::BufReader::new(std::fs::File::open(source)?);
        let mut output = std::io::BufWriter::new(std::fs::File::create(&partial)?);
        let mut buf = vec![0u8; CHUNK_LEN];
        let mut total = 0u64;
        for index in 0..attachment.data_chunks() {
            let want = attachment.chunk_data_len(index);
            input.read_exact(&mut buf[..want])?;
            total += want as u64;
            let sealed = seal_chunk(
                &attachment.key,
                &blob,
                index,
                attachment.chunks,
                &buf[..want],
            )
            .map_err(|_| std::io::Error::other("seal"))?;
            output.write_all(&sealed)?;
        }
        void_crypto::Zeroize::zeroize(&mut buf);
        // A file that grew while it was read is not the file the user chose.
        let mut extra = [0u8; 1];
        if total != size || input.read(&mut extra)? != 0 {
            return Err(std::io::Error::other("the file changed while it was read"));
        }
        output.flush()?;
        output.get_ref().sync_all()?;
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&partial);
        return Err(VoidStatus::Failed);
    }
    std::fs::rename(&partial, sealed_copy_path(dir, &blob)).map_err(|_| VoidStatus::Failed)?;
    Ok(attachment)
}

/// The attachment's 16-byte id — its relay address, which is also how
/// [`void_engine_messages`] names it.
///
/// # Safety
/// `handle` must be valid and `out_id` valid for 16 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn void_attachment_id(
    handle: *const VoidAttachment,
    out_id: *mut u8,
) -> VoidStatus {
    if handle.is_null() || out_id.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let handle = retain(handle);
        let id = handle.attachment.blob_id();
        std::ptr::copy_nonoverlapping(id.as_ptr(), out_id, 16);
        VoidStatus::Ok
    })
}

/// How far a transfer has got: chunks done and chunks in all, padding
/// included. Safe from any thread while the transfer runs.
///
/// # Safety
/// `handle` must be valid; the outputs must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn void_attachment_progress(
    handle: *const VoidAttachment,
    out_done: *mut u32,
    out_total: *mut u32,
) -> VoidStatus {
    if handle.is_null() || out_done.is_null() || out_total.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let handle = retain(handle);
        *out_done = handle.progress.done();
        *out_total = handle.progress.total();
        VoidStatus::Ok
    })
}

/// Stop a transfer at its next chunk; it returns `Cancelled`.
///
/// # Safety
/// `handle` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_attachment_cancel(handle: *const VoidAttachment) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| retain(handle).progress.cancel()));
}

/// Release an attachment handle. Its key is wiped once nothing is using it.
///
/// # Safety
/// `handle` must have come from this crate and must not be used after.
#[no_mangle]
pub unsafe extern "C" fn void_attachment_free(handle: *mut VoidAttachment) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        drop(std::sync::Arc::from_raw(handle as *const VoidAttachment));
    }));
}

/// Park a prepared attachment on the relay, over a circuit of its own.
///
/// **Blocks** for the whole upload. Runs again cleanly after a failure:
/// chunks the relay already holds are acknowledged, not duplicated. Returns
/// `Offline` if Tor or the relay could not be reached, `Failed` if the relay
/// refused (it may be full), `Cancelled` after [`void_attachment_cancel`].
///
/// # Safety
/// `tor` and `handle` must be valid; `onion_address` NUL-terminated UTF-8.
#[no_mangle]
pub unsafe extern "C" fn void_attachment_upload(
    tor: *const VoidTorHandle,
    onion_address: *const c_char,
    port: u16,
    handle: *const VoidAttachment,
) -> VoidStatus {
    if tor.is_null() || onion_address.is_null() || handle.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(address) = CStr::from_ptr(onion_address).to_str() else {
            return VoidStatus::BadArgument;
        };
        let handle = retain(handle);
        if !handle.has_whole_copy() {
            return VoidStatus::Failed;
        }
        let mut first = true;
        on_fresh_circuits(&(*tor).inner, address, port, &handle.progress, |stream| {
            // The first stream starts from nothing: a run before this one, if
            // there was one, may have parked anything or nothing. After that,
            // everything the relay acknowledged on a broken stream is parked.
            let start = if first { 0 } else { handle.progress.done() };
            first = false;
            upload_attachment(stream, &handle, start)
        })
    })
}

/// How many circuits one transfer opens before it reports `Offline`.
const TRANSFER_CIRCUITS: u32 = 4;

/// Run a transfer over a fresh isolated circuit, and when the circuit cannot
/// be opened or breaks partway — `run` returns `Offline` — over another, a
/// few times, waiting a little longer each time.
///
/// A circuit to an onion service sometimes takes far longer to open than it
/// should, and a long transfer can lose its circuit to a network change. One
/// such circuit used to fail the whole transfer with "couldn't reach the
/// relay"; now it costs a few seconds. `run` is told nothing about which
/// attempt this is: it carries on from wherever the transfer got to.
fn on_fresh_circuits(
    tor: &void_tor::TorHandle,
    address: &str,
    port: u16,
    progress: &void_client::attachment::Progress,
    mut run: impl FnMut(&mut void_tor::IsolatedStream) -> VoidStatus,
) -> VoidStatus {
    let mut status = VoidStatus::Offline;
    for attempt in 0..TRANSFER_CIRCUITS {
        if progress.is_cancelled() {
            return VoidStatus::Cancelled;
        }
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_secs(1 << attempt));
        }
        status = match tor.open_isolated(address, port) {
            Ok(mut stream) => run(&mut stream),
            Err(_) => VoidStatus::Offline,
        };
        if status != VoidStatus::Offline {
            return status;
        }
    }
    status
}

/// The body of [`void_attachment_upload`], over any stream to the relay,
/// from chunk `start` on.
fn upload_attachment<S: std::io::Read + std::io::Write>(
    stream: &mut S,
    handle: &VoidAttachment,
    start: u32,
) -> VoidStatus {
    use std::io::{Read, Seek};
    use void_proto::attachment::{seal_chunk, SEALED_CHUNK_LEN};
    let Ok(file) = std::fs::File::open(handle.sealed_copy()) else {
        return VoidStatus::Failed;
    };
    let mut local = std::io::BufReader::new(file);
    let a = &handle.attachment;
    let blob = a.blob_id();
    let data = a.data_chunks();
    if start > 0 && start < data {
        let offset = u64::from(start) * SEALED_CHUNK_LEN as u64;
        if local.seek(std::io::SeekFrom::Start(offset)).is_err() {
            return VoidStatus::Failed;
        }
    }
    let result = void_client::attachment::upload_from(
        stream,
        &a.token,
        a.chunks,
        start,
        |index| {
            if index < data {
                let mut sealed = vec![0u8; SEALED_CHUNK_LEN];
                local
                    .read_exact(&mut sealed)
                    .map_err(|_| void_client::ClientError::Storage)?;
                Ok(sealed)
            } else {
                // Padding, sealed like the rest so the relay cannot tell where
                // the file ends. Deterministic, so an upload run a second time
                // sends the same bytes.
                seal_chunk(&a.key, &blob, index, a.chunks, &[])
                    .map_err(|_| void_client::ClientError::Protocol)
            }
        },
        &handle.progress,
    );
    match result {
        Ok(()) => VoidStatus::Ok,
        Err(e) => transfer_status(e),
    }
}

/// This engine's own fingerprint, 32 bytes, into `out` — how the platform
/// tells its own profile picture from a contact's.
///
/// # Safety
/// `engine` must be valid, `out` 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_own_fingerprint(
    engine: *const VoidEngine,
    out: *mut u8,
) -> VoidStatus {
    if engine.is_null() || out.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        let fp = guard.fingerprint();
        std::ptr::copy_nonoverlapping(fp.as_ptr(), out, 32);
        VoidStatus::Ok
    })
}

/// Set this user's profile picture (D-042) — an attachment already prepared
/// and uploaded, as for any file — or remove it with a null `handle`, and send
/// the change to every contact that can be messaged. Not a message: nothing
/// appears in any conversation.
///
/// # Safety
/// `engine` must be valid; `handle` valid or null.
#[no_mangle]
pub unsafe extern "C" fn void_engine_set_profile_picture(
    engine: *mut VoidEngine,
    handle: *const VoidAttachment,
    now: u64,
) -> VoidStatus {
    if engine.is_null() {
        return VoidStatus::BadArgument;
    }
    if !plausible_seconds(now) {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let picture = if handle.is_null() {
            None
        } else {
            let handle = retain(handle);
            (*engine).remember_attachment(&handle.attachment, false);
            Some(handle.attachment.clone())
        };
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.set_profile_picture(picture, now) {
            Ok(()) => VoidStatus::Ok,
            Err(e) => client_status(e),
        }
    })
}

/// Send this user's profile picture, if there is one, to one contact — one
/// just made, who has not had it.
///
/// # Safety
/// `engine` must be valid, `fingerprint` 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_send_profile_picture(
    engine: *mut VoidEngine,
    fingerprint: *const u8,
    now: u64,
) -> VoidStatus {
    if engine.is_null() || fingerprint.is_null() || !plausible_seconds(now) {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let mut fp = [0u8; 32];
        std::ptr::copy_nonoverlapping(fingerprint, fp.as_mut_ptr(), 32);
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.send_profile_picture_to(&fp, now) {
            Ok(()) => VoidStatus::Ok,
            Err(e) => client_status(e),
        }
    })
}

/// Every profile picture this device knows, as entries of 49 bytes: whose it
/// is (32 — this user's own under its own fingerprint), the attachment id to
/// open, fetch and read it by (16), and 1 if this device already holds its
/// sealed copy, else 0.
///
/// # Safety
/// `engine` must be valid. Free the result with [`void_free_bytes`].
#[no_mangle]
pub unsafe extern "C" fn void_engine_profile_pictures(engine: *const VoidEngine) -> VoidBytes {
    if engine.is_null() {
        return VoidBytes::empty();
    }
    guard_bytes(|| {
        let pictures = {
            let Ok(guard) = (*engine).inner.lock() else {
                return VoidBytes::empty();
            };
            guard.profile_pictures()
        };
        let dir = (*engine).attachments.clone();
        let mut out = Vec::with_capacity(pictures.len() * 49);
        for (owner, picture) in pictures {
            let id = picture.blob_id();
            let expected =
                u64::from(picture.data_chunks()) * void_proto::attachment::SEALED_CHUNK_LEN as u64;
            let here = dir.as_ref().is_some_and(|d| {
                std::fs::metadata(sealed_copy_path(d, &id)).is_ok_and(|m| m.len() == expected)
            });
            out.extend_from_slice(&owner);
            out.extend_from_slice(&id);
            out.push(u8::from(here));
        }
        VoidBytes::from_vec(out)
    })
}

/// Contacts whose profile picture changed since this was last called, 32
/// bytes of fingerprint each. Ask after a tick that received anything.
///
/// # Safety
/// `engine` must be valid. Free the result with [`void_free_bytes`].
#[no_mangle]
pub unsafe extern "C" fn void_engine_take_profile_changes(engine: *mut VoidEngine) -> VoidBytes {
    if engine.is_null() {
        return VoidBytes::empty();
    }
    guard_bytes(|| {
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidBytes::empty();
        };
        VoidBytes::from_vec(guard.take_profile_changes().concat())
    })
}

/// Send an uploaded attachment to a contact: the pointer goes through the
/// ratchet like any message, and the file is in the history from now on.
/// Upload first; a pointer sent before its blob is parked points at nothing.
///
/// # Safety
/// `engine` and `handle` must be valid, `fingerprint` 32 readable bytes,
/// `out_message_id` a valid output pointer.
#[no_mangle]
pub unsafe extern "C" fn void_engine_send_attachment(
    engine: *mut VoidEngine,
    fingerprint: *const u8,
    handle: *const VoidAttachment,
    now: u64,
    out_message_id: *mut u64,
) -> VoidStatus {
    if engine.is_null() || fingerprint.is_null() || handle.is_null() || out_message_id.is_null() {
        return VoidStatus::BadArgument;
    }
    if !plausible_seconds(now) {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let handle = retain(handle);
        let mut fp = [0u8; 32];
        std::ptr::copy_nonoverlapping(fingerprint, fp.as_mut_ptr(), 32);
        let Ok(mut guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match guard.send_attachment(&fp, handle.attachment.clone(), now) {
            Ok(id) => {
                drop(guard);
                (*engine).remember_attachment(&handle.attachment, false);
                *out_message_id = id;
                VoidStatus::Ok
            }
            Err(e) => client_status(e),
        }
    })
}

/// A handle to an attachment in the history, by the id
/// [`void_engine_messages`] gives — to fetch one received here, or to look
/// again at one sent from here.
///
/// # Safety
/// `engine` must be valid, `id` 16 readable bytes, `out` a valid output
/// pointer. Free the handle with [`void_attachment_free`].
#[no_mangle]
pub unsafe extern "C" fn void_engine_attachment_open(
    engine: *const VoidEngine,
    id: *const u8,
    out: *mut *mut VoidAttachment,
) -> VoidStatus {
    if engine.is_null() || id.is_null() || out.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let mut blob = [0u8; 16];
        std::ptr::copy_nonoverlapping(id, blob.as_mut_ptr(), 16);
        let Some(dir) = (*engine).attachments.clone() else {
            return VoidStatus::Failed;
        };
        let Some(found) = (*engine).find_attachment(&blob) else {
            return VoidStatus::Failed;
        };
        let handle = std::sync::Arc::new(VoidAttachment {
            attachment: found.attachment,
            incoming: found.incoming,
            dir,
            progress: void_client::attachment::Progress::new(),
        });
        *out = std::sync::Arc::into_raw(handle) as *mut VoidAttachment;
        VoidStatus::Ok
    })
}

/// Fetch a received attachment's blob from the relay, over a circuit of its
/// own, into this device's sealed copy — every chunk checked as it arrives —
/// then ask the relay to delete it.
///
/// **Blocks** for the whole download. Every chunk is fetched, padding
/// included, so the relay learns no more about the file's size than the
/// upload told it. `Ok` at once if the copy is already here. `Expired` if the
/// relay no longer has the blob; `Failed` if what it sent did not
/// authenticate, which nothing but a misbehaving relay produces.
///
/// # Safety
/// `tor` and `handle` must be valid; `onion_address` NUL-terminated UTF-8.
#[no_mangle]
pub unsafe extern "C" fn void_attachment_download(
    tor: *const VoidTorHandle,
    onion_address: *const c_char,
    port: u16,
    handle: *const VoidAttachment,
) -> VoidStatus {
    if tor.is_null() || onion_address.is_null() || handle.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(address) = CStr::from_ptr(onion_address).to_str() else {
            return VoidStatus::BadArgument;
        };
        let handle = retain(handle);
        if handle.has_whole_copy() {
            return VoidStatus::Ok;
        }
        on_fresh_circuits(&(*tor).inner, address, port, &handle.progress, |stream| {
            download_attachment(stream, &handle)
        })
    })
}

/// The body of [`void_attachment_download`], over any stream to the relay.
fn download_attachment<S: std::io::Read + std::io::Write>(
    stream: &mut S,
    handle: &VoidAttachment,
) -> VoidStatus {
    use std::io::Write;
    use void_proto::attachment::open_chunk;
    if create_private_dir(&handle.dir).is_err() {
        return VoidStatus::Failed;
    }
    let a = &handle.attachment;
    let blob = a.blob_id();
    let partial = partial_copy_path(&handle.dir, &blob);
    let data = a.data_chunks();
    // Carry on from what an earlier stream wrote — every chunk in the partial
    // copy authenticated before it was written, and a chunk half written when
    // that stream broke is cut off here. Past the file's own chunks, what is
    // left is padding, fetched only so the relay sees the whole blob go; carry
    // on from wherever the last stream got to in it.
    let (file, start) = match resume_partial(&partial, data) {
        Some((file, kept)) if kept >= data => (file, handle.progress.done().clamp(data, a.chunks)),
        Some((file, kept)) => (file, kept),
        None => return VoidStatus::Failed,
    };
    let mut output = std::io::BufWriter::new(file);
    let result = void_client::attachment::download_from(
        stream,
        &a.token,
        a.chunks,
        start,
        |index, sealed| {
            if index >= data {
                // Padding: fetched only so the relay cannot tell where the
                // file ends. Nothing to keep.
                return Ok(());
            }
            let mut opened = open_chunk(&a.key, &blob, index, a.chunks, sealed)
                .map_err(|_| void_client::ClientError::Protocol)?;
            void_crypto::Zeroize::zeroize(&mut opened);
            output
                .write_all(sealed)
                .map_err(|_| void_client::ClientError::Storage)
        },
        &handle.progress,
    );
    let finished = result.and_then(|()| {
        output
            .flush()
            .and_then(|()| output.get_ref().sync_all())
            .map_err(|_| void_client::ClientError::Storage)
    });
    drop(output);
    if let Err(e) = finished {
        // A broken stream keeps what it fetched, for the next one to carry
        // on from. Anything else — a chunk that did not authenticate, a blob
        // the relay no longer has — starts again from nothing next time.
        if e != void_client::ClientError::TorUnavailable {
            let _ = std::fs::remove_file(&partial);
        }
        return transfer_status(e);
    }
    if std::fs::rename(&partial, handle.sealed_copy()).is_err() {
        return VoidStatus::Failed;
    }
    // The relay holds it no longer than it must. Best effort: if this fails,
    // the blob expires on its own.
    if handle.incoming {
        let _ = void_client::attachment::delete(stream, &a.token);
    }
    VoidStatus::Ok
}

/// Open a download's partial copy to append to, keeping only whole chunks of
/// it, and say how many it holds — none, for a download starting afresh.
fn resume_partial(path: &std::path::Path, data_chunks: u32) -> Option<(std::fs::File, u32)> {
    use void_proto::attachment::SEALED_CHUNK_LEN;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .ok()?;
    let len = file.metadata().ok()?.len();
    let whole = (len / SEALED_CHUNK_LEN as u64).min(u64::from(data_chunks));
    let kept = whole * SEALED_CHUNK_LEN as u64;
    if kept != len {
        file.set_len(kept).ok()?;
    }
    Some((file, whole as u32))
}

#[cfg(test)]
mod partial_copy_tests {
    use super::resume_partial;
    use void_proto::attachment::SEALED_CHUNK_LEN;

    #[test]
    fn a_partial_copy_keeps_whole_chunks_and_cuts_a_torn_one() {
        let dir = std::env::temp_dir().join(format!("void-partial-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("x.part");
        let _ = std::fs::remove_file(&path);

        // Nothing yet: a fresh start.
        let (_, kept) = resume_partial(&path, 10).unwrap();
        assert_eq!(kept, 0);

        // Three whole chunks and part of a fourth, as a broken stream leaves it.
        std::fs::write(&path, vec![7u8; 3 * SEALED_CHUNK_LEN + 100]).unwrap();
        let (_, kept) = resume_partial(&path, 10).unwrap();
        assert_eq!(kept, 3);
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            3 * SEALED_CHUNK_LEN as u64
        );

        // Never more than the file's own chunks, whatever is on disk.
        std::fs::write(&path, vec![7u8; 12 * SEALED_CHUNK_LEN]).unwrap();
        let (_, kept) = resume_partial(&path, 10).unwrap();
        assert_eq!(kept, 10);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Open the attachment `id` from this device's sealed copy, into memory.
///
/// For showing an image. A file to hand to another app goes through
/// [`void_engine_attachment_export`] instead. `Failed` if the copy is not
/// here yet ([`void_attachment_download`] first) or does not authenticate.
///
/// # Safety
/// `engine` must be valid, `id` 16 readable bytes, `out` a valid output
/// pointer. Free the result with [`void_free_bytes`].
#[no_mangle]
pub unsafe extern "C" fn void_engine_attachment_read(
    engine: *const VoidEngine,
    id: *const u8,
    out: *mut VoidBytes,
) -> VoidStatus {
    if engine.is_null() || id.is_null() || out.is_null() {
        return VoidStatus::BadArgument;
    }
    *out = VoidBytes::empty();
    guard(|| {
        let mut plaintext = Vec::new();
        match open_sealed_copy(&*engine, id, |chunk| {
            plaintext.extend_from_slice(chunk);
            Ok(())
        }) {
            Ok(()) => {
                *out = VoidBytes::from_vec(plaintext);
                VoidStatus::Ok
            }
            Err(status) => {
                void_crypto::Zeroize::zeroize(&mut plaintext);
                status
            }
        }
    })
}

/// Write the attachment `id` out in the clear to `dest_path`, for handing to
/// another app — a viewer, the share sheet. The platform owns that file from
/// then on and should delete it when it is done.
///
/// # Safety
/// `engine` must be valid, `id` 16 readable bytes, `dest_path`
/// NUL-terminated UTF-8.
#[no_mangle]
pub unsafe extern "C" fn void_engine_attachment_export(
    engine: *const VoidEngine,
    id: *const u8,
    dest_path: *const c_char,
) -> VoidStatus {
    if engine.is_null() || id.is_null() || dest_path.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        use std::io::Write;
        let Ok(dest) = CStr::from_ptr(dest_path).to_str() else {
            return VoidStatus::BadArgument;
        };
        let dest = std::path::Path::new(dest);
        let Ok(file) = std::fs::File::create(dest) else {
            return VoidStatus::Failed;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o600));
        }
        let mut output = std::io::BufWriter::new(file);
        let result = open_sealed_copy(&*engine, id, |chunk| {
            output.write_all(chunk).map_err(|_| VoidStatus::Failed)
        })
        .and_then(|()| output.flush().map_err(|_| VoidStatus::Failed));
        drop(output);
        match result {
            Ok(()) => VoidStatus::Ok,
            Err(status) => {
                let _ = std::fs::remove_file(dest);
                status
            }
        }
    })
}

/// Decrypt this device's sealed copy of attachment `id`, handing the file's
/// bytes to `sink` a chunk at a time.
unsafe fn open_sealed_copy(
    engine: &VoidEngine,
    id: *const u8,
    mut sink: impl FnMut(&[u8]) -> Result<(), VoidStatus>,
) -> Result<(), VoidStatus> {
    use std::io::Read;
    use void_proto::attachment::{open_chunk, SEALED_CHUNK_LEN};
    let mut blob = [0u8; 16];
    std::ptr::copy_nonoverlapping(id, blob.as_mut_ptr(), 16);
    let dir = engine.attachments.as_ref().ok_or(VoidStatus::Failed)?;
    let a = engine
        .find_attachment(&blob)
        .ok_or(VoidStatus::Failed)?
        .attachment;
    let file = std::fs::File::open(sealed_copy_path(dir, &blob)).map_err(|_| VoidStatus::Failed)?;
    let mut input = std::io::BufReader::new(file);
    let mut sealed = vec![0u8; SEALED_CHUNK_LEN];
    for index in 0..a.data_chunks() {
        input
            .read_exact(&mut sealed)
            .map_err(|_| VoidStatus::Failed)?;
        let mut chunk =
            open_chunk(&a.key, &blob, index, a.chunks, &sealed).map_err(|_| VoidStatus::Failed)?;
        let result = sink(&chunk[..a.chunk_data_len(index)]);
        void_crypto::Zeroize::zeroize(&mut chunk);
        result?;
    }
    Ok(())
}

/// Remove sealed copies that no message points at any more — their messages
/// expired — once they are a couple of hours old. Runs by itself when an
/// engine opens and from the retrieval slot; exposed for a platform that
/// wants to run it sooner.
///
/// # Safety
/// `engine` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_engine_sweep_attachments(engine: *const VoidEngine) -> VoidStatus {
    if engine.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        sweep_attachments(&*engine);
        VoidStatus::Ok
    })
}

// --- calls ---------------------------------------------------------------
//
// A call has two halves that cross this boundary separately, because they
// have nothing to do with each other. Signalling — place, answer, end, and
// the event queue — goes through the engine like any message. Media is a
// direct onion connection, and the platform pushes and pulls opaque audio
// frames through `VoidCallMedia`, which owns the encryption.
//
// The platform never sees a media key. It hands over encoded audio and gets
// encoded audio back; everything between those two points is this crate's
// problem. See `void_proto::call` and `void_tor::call` (D-024).
//
// ## Threads, and why these handles are reference-counted
//
// A call is used from several threads at once: one sends, one receives, and
// the UI thread hangs up. An earlier version gave both `send` and `recv` a
// `&mut` to the same struct with no lock — a data race — and freed it from the
// UI thread while the receiving thread could still be inside `recv`. Now:
//
// - the sending and receiving halves are separate, each behind its own lock,
//   so a receive blocked on the network never delays a send;
// - `void_call_media_close` and `void_call_host_cancel` wake a blocked
//   receive or accept within about a tenth of a second;
// - the handles are `Arc`s, and every call takes its own reference for its
//   duration, so a free racing an in-flight call leaves that call a live
//   object to finish with.
//
// The contract for the platform is still: close (or cancel), join the threads
// that use the handle, then free — and never start a call on a handle after
// freeing it.

/// A published onion service waiting for the callee to connect.
pub struct VoidCallHost {
    host: Mutex<Option<void_tor::call::CallHost>>,
    address: String,
    cancelled: std::sync::atomic::AtomicBool,
}

/// The receiving half of a call: the stream, the opener, and — in a video
/// call — the depacketizer reassembling the other end's video units.
type Receiving = (
    void_tor::call::MediaReader,
    void_proto::call::MediaOpener,
    void_proto::video::Depacketizer,
);

/// Whole video units held for the platform before it is assumed to have
/// stopped taking them.
const MAX_WAITING_VIDEO_UNITS: usize = 30;

/// One call's media connection, with its encryption attached.
///
/// A video call adds two lanes beside the audio, each behind its own lock so
/// that nothing waits on the network to touch them: encoded units the camera
/// produced, waiting to be cut into slices by the sending thread, and units
/// the receiving thread reassembled, waiting for the platform's decoder. The
/// flags the two ends tell each other — "send me a keyframe", "my camera is
/// off" — cross between the threads as atomics, never as a lock one of them
/// could be holding while it waits two seconds for a frame.
pub struct VoidCallMedia {
    sending: Mutex<(void_tor::call::MediaWriter, void_proto::call::MediaSealer)>,
    receiving: Mutex<Receiving>,
    outgoing_video: Mutex<void_proto::video::Packetizer>,
    incoming_video: Mutex<std::collections::VecDeque<void_proto::video::VideoUnit>>,
    /// This end is discarding video until a keyframe arrives, and says so.
    awaiting_keyframe: std::sync::atomic::AtomicBool,
    /// The other end asked for a keyframe since the platform last checked.
    peer_wants_keyframe: std::sync::atomic::AtomicBool,
    /// The other end says its camera is off.
    peer_camera_off: std::sync::atomic::AtomicBool,
    closed: std::sync::atomic::AtomicBool,
    /// The other end's frames say it can take a switch to video mid-call
    /// (D-041). Learned from the first frame it sends; a client from before
    /// switching never says so, and is never switched on.
    peer_can_switch: std::sync::atomic::AtomicBool,
    /// The platform asked to start sending video on a voice call, and this
    /// end has not yet sent the frame that says so.
    switch_requested: std::sync::atomic::AtomicBool,
    /// This end's frames are video-call size: a video call, or a voice call
    /// whose camera this end turned on.
    sends_video: std::sync::atomic::AtomicBool,
    /// The other end's frames are video-call size.
    receives_video: std::sync::atomic::AtomicBool,
}

impl VoidCallMedia {
    fn new(
        socket: void_tor::call::MediaSocket,
        secret: &[u8; 32],
        role: void_proto::call::Role,
        call_id: [u8; 16],
        video: bool,
    ) -> VoidCallMedia {
        let mode = void_proto::call::MediaMode::for_call(video);
        let (reader, writer) = socket.split(mode);
        let (sealer, opener) =
            void_proto::call::MediaStream::with_mode(secret, role, call_id, mode).split();
        VoidCallMedia {
            sending: Mutex::new((writer, sealer)),
            receiving: Mutex::new((reader, opener, void_proto::video::Depacketizer::new())),
            outgoing_video: Mutex::new(void_proto::video::Packetizer::new()),
            incoming_video: Mutex::new(std::collections::VecDeque::new()),
            awaiting_keyframe: std::sync::atomic::AtomicBool::new(true),
            peer_wants_keyframe: std::sync::atomic::AtomicBool::new(false),
            peer_camera_off: std::sync::atomic::AtomicBool::new(false),
            closed: std::sync::atomic::AtomicBool::new(false),
            peer_can_switch: std::sync::atomic::AtomicBool::new(false),
            switch_requested: std::sync::atomic::AtomicBool::new(false),
            sends_video: std::sync::atomic::AtomicBool::new(video),
            receives_video: std::sync::atomic::AtomicBool::new(video),
        }
    }

    /// Whether this end's video lane is open, or about to be: units pushed
    /// now go out once the switch frame has.
    fn takes_video(&self) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        self.sends_video.load(SeqCst) || self.switch_requested.load(SeqCst)
    }

    fn is_closed(&self) -> bool {
        self.closed.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn close(&self) {
        self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Take a counted reference to a handle the platform holds, so the object
/// outlives this call even if the platform frees its handle meanwhile.
///
/// # Safety
/// `ptr` must have come from `Arc::into_raw` and not yet have been freed.
unsafe fn retain<T>(ptr: *const T) -> std::sync::Arc<T> {
    std::sync::Arc::increment_strong_count(ptr);
    std::sync::Arc::from_raw(ptr)
}

/// Why a call ended, matching `void_proto::call::EndReason`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VoidCallEndReason {
    /// The user hung up.
    HungUp = 1,
    /// The user declined an incoming call.
    Declined = 2,
    /// Nobody answered in time.
    Missed = 3,
    /// The media connection failed or was lost.
    Failed = 4,
    /// The other end was already on a call.
    Busy = 5,
}

impl VoidCallEndReason {
    fn to_proto(self) -> void_proto::call::EndReason {
        use void_proto::call::EndReason as E;
        match self {
            VoidCallEndReason::HungUp => E::HungUp,
            VoidCallEndReason::Declined => E::Declined,
            VoidCallEndReason::Missed => E::Missed,
            VoidCallEndReason::Failed => E::Failed,
            VoidCallEndReason::Busy => E::Busy,
        }
    }

    fn from_proto(r: void_proto::call::EndReason) -> u8 {
        use void_proto::call::EndReason as E;
        match r {
            E::HungUp => 1,
            E::Declined => 2,
            E::Missed => 3,
            E::Failed => 4,
            E::Busy => 5,
        }
    }
}

/// What one [`void_call_media_recv`] produced.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VoidMediaRecv {
    /// An authenticated frame of audio, in the output buffer. Play it.
    Audio = 0,
    /// An authenticated frame of silence. Nothing to play — but it proves the
    /// other end is there, which is how the caller learns the call connected.
    Silence = 1,
    /// Nothing usable arrived: a two-second wait with no whole frame, or a
    /// frame that did not authenticate, or a replay. Play nothing. Many in a
    /// row mean the connection has stalled.
    Nothing = 2,
    /// The connection is gone, or the handle was closed. End the call.
    Closed = 3,
}

/// Publish an ephemeral onion service for an outgoing call.
///
/// Returns immediately, before the service is reachable — the descriptor
/// upload takes a few seconds and overlaps the peer's polling delay. Call
/// [`void_engine_place_call`] with the address as soon as this returns, and
/// [`void_call_host_accept`] on a background thread straight after that.
///
/// # Safety
/// `tor` must be valid. `key_dir` must be a valid, NUL-terminated UTF-8
/// string naming a directory this call may delete when it ends.
#[no_mangle]
pub unsafe extern "C" fn void_call_host_publish(
    tor: *const VoidTorHandle,
    key_dir: *const c_char,
    out: *mut *mut VoidCallHost,
) -> VoidStatus {
    if tor.is_null() || key_dir.is_null() || out.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(key_dir) = CStr::from_ptr(key_dir).to_str() else {
            return VoidStatus::BadArgument;
        };
        match (*tor)
            .inner
            .publish_call_service(std::path::Path::new(key_dir))
        {
            Ok(host) => {
                let address = String::from(host.onion_address());
                let handle = std::sync::Arc::new(VoidCallHost {
                    host: Mutex::new(Some(host)),
                    address,
                    cancelled: std::sync::atomic::AtomicBool::new(false),
                });
                *out = std::sync::Arc::into_raw(handle) as *mut VoidCallHost;
                VoidStatus::Ok
            }
            Err(_) => VoidStatus::Offline,
        }
    })
}

/// The onion address of a published call service, as UTF-8 bytes.
///
/// # Safety
/// `host` must be valid. Free the result with [`void_free_bytes`].
#[no_mangle]
pub unsafe extern "C" fn void_call_host_address(host: *const VoidCallHost) -> VoidBytes {
    if host.is_null() {
        return VoidBytes::empty();
    }
    guard_bytes(|| {
        let host = retain(host);
        VoidBytes::from_vec(host.address.as_bytes().to_vec())
    })
}

/// Block until the callee connects, then hand back the media connection.
///
/// Call it on a background thread as soon as the call is placed — not once an
/// answer has come back through the relay. The callee dials the moment they
/// answer, and their first authenticated frame is the answer (see
/// [`void_engine_mark_call_connected`]). Blocks for up to the caller's answer
/// window, or until [`void_call_host_cancel`]. Can succeed once per host.
///
/// # Safety
/// `host`, `media_secret` (32 bytes), `call_id` (16 bytes), and `out` must be
/// valid.
#[no_mangle]
pub unsafe extern "C" fn void_call_host_accept(
    host: *mut VoidCallHost,
    media_secret: *const u8,
    call_id: *const u8,
    video: bool,
    out: *mut *mut VoidCallMedia,
) -> VoidStatus {
    if host.is_null() || media_secret.is_null() || call_id.is_null() || out.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let handle = retain(host as *const VoidCallHost);
        let Some(h) = handle.host.lock().ok().and_then(|mut slot| slot.take()) else {
            return VoidStatus::BadArgument;
        };
        let mut secret = [0u8; 32];
        secret.copy_from_slice(std::slice::from_raw_parts(media_secret, 32));
        let mut id = [0u8; 16];
        id.copy_from_slice(std::slice::from_raw_parts(call_id, 16));

        let status = match h.accept(&handle.cancelled) {
            Ok(socket) => {
                let media =
                    VoidCallMedia::new(socket, &secret, void_proto::call::Role::Caller, id, video);
                *out = std::sync::Arc::into_raw(std::sync::Arc::new(media)) as *mut VoidCallMedia;
                VoidStatus::Ok
            }
            Err(_) => VoidStatus::Offline,
        };
        void_crypto::Zeroize::zeroize(&mut secret);
        status
    })
}

/// Stop waiting for the callee: a blocked [`void_call_host_accept`] returns
/// `Offline` within about a tenth of a second. The caller hung up while it
/// rang.
///
/// # Safety
/// `host` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_call_host_cancel(host: *const VoidCallHost) {
    if host.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        retain(host)
            .cancelled
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }));
}

/// Release a call host. Cancels a pending accept; the service is unpublished
/// and its keys deleted once nothing is using it.
///
/// # Safety
/// `host` must have come from [`void_call_host_publish`] and must not be used
/// after.
#[no_mangle]
pub unsafe extern "C" fn void_call_host_free(host: *mut VoidCallHost) {
    if host.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let handle = std::sync::Arc::from_raw(host as *const VoidCallHost);
        handle
            .cancelled
            .store(true, std::sync::atomic::Ordering::SeqCst);
        drop(handle);
    }));
}

/// Dial the caller's onion service to join a call (the callee side). `video`
/// must be what the offer said — both ends frame the call the same way, or no
/// frame opens.
///
/// # Safety
/// `tor` must be valid. `onion_address` must be a valid, NUL-terminated UTF-8
/// string. `media_secret` is 32 bytes and `call_id` is 16.
#[no_mangle]
pub unsafe extern "C" fn void_call_media_connect(
    tor: *const VoidTorHandle,
    onion_address: *const c_char,
    port: u16,
    media_secret: *const u8,
    call_id: *const u8,
    video: bool,
    out: *mut *mut VoidCallMedia,
) -> VoidStatus {
    if tor.is_null()
        || onion_address.is_null()
        || media_secret.is_null()
        || call_id.is_null()
        || out.is_null()
    {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(address) = CStr::from_ptr(onion_address).to_str() else {
            return VoidStatus::BadArgument;
        };
        let mut secret = [0u8; 32];
        secret.copy_from_slice(std::slice::from_raw_parts(media_secret, 32));
        let mut id = [0u8; 16];
        id.copy_from_slice(std::slice::from_raw_parts(call_id, 16));

        let status = match (*tor).inner.connect_call(address, port) {
            Ok(socket) => {
                let media =
                    VoidCallMedia::new(socket, &secret, void_proto::call::Role::Callee, id, video);
                *out = std::sync::Arc::into_raw(std::sync::Arc::new(media)) as *mut VoidCallMedia;
                VoidStatus::Ok
            }
            Err(_) => VoidStatus::Offline,
        };
        void_crypto::Zeroize::zeroize(&mut secret);
        status
    })
}

/// Encrypt and send one encoded audio frame.
///
/// `audio` is whatever the platform's codec produced, at most
/// [`void_call_media_payload_len`] bytes. Passing a null pointer with zero
/// length sends a silence frame, which is what keeps the cadence constant
/// while nobody is speaking — see `void_proto::call` on why that matters.
///
/// `Ok` also covers a frame dropped because the circuit is backed up: queued
/// audio is only delay. `Offline` means the connection is gone.
///
/// Call it from one sending thread. It never waits on a receive.
///
/// # Safety
/// `media` must be valid. `audio` must point to `audio_len` readable bytes, or
/// be null when `audio_len` is zero.
#[no_mangle]
pub unsafe extern "C" fn void_call_media_send(
    media: *mut VoidCallMedia,
    audio: *const u8,
    audio_len: usize,
) -> VoidStatus {
    if media.is_null() || (audio.is_null() && audio_len != 0) {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let media = retain(media as *const VoidCallMedia);
        if media.is_closed() {
            return VoidStatus::Offline;
        }
        let frame_audio: &[u8] = if audio_len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(audio, audio_len)
        };
        let Ok(mut sending) = media.sending.lock() else {
            return VoidStatus::Internal;
        };
        let (writer, sealer) = &mut *sending;
        use std::sync::atomic::Ordering::SeqCst;
        use void_proto::call::{control, MediaMode};
        let sending_video = sealer.mode() == MediaMode::Video;
        // In a video call every frame carries the next slice of the video
        // lane, data or not, so the frame is one size either way.
        let slice = if sending_video {
            let Ok(mut lane) = media.outgoing_video.lock() else {
                return VoidStatus::Internal;
            };
            lane.set_wants_keyframe(
                media
                    .awaiting_keyframe
                    .load(std::sync::atomic::Ordering::SeqCst),
            );
            lane.next_slice()
        } else {
            Vec::new()
        };
        // D-041: every frame says this end can switch, and — while its own
        // direction has no slices to say it in — that it is waiting for a
        // keyframe of the other end's video.
        let mut flags = control::CAN_SWITCH;
        if !sending_video
            && media.receives_video.load(SeqCst)
            && media.awaiting_keyframe.load(SeqCst)
        {
            flags |= control::WANTS_KEYFRAME;
        }
        let switching = !sending_video
            && media.switch_requested.load(SeqCst)
            && media.peer_can_switch.load(SeqCst);
        if switching {
            flags |= control::SWITCH_TO_VIDEO;
        }
        let Ok((frame, carried)) = sealer.seal_frame(frame_audio, &slice, flags) else {
            return VoidStatus::BadArgument;
        };
        match writer.send_frame(&frame) {
            Ok(true) => {
                // The frame that says "video size from now on" is on its way,
                // so from the next frame on, it is.
                if switching && carried {
                    sealer.set_mode(MediaMode::Video);
                    writer.set_mode(MediaMode::Video);
                    media.sends_video.store(true, SeqCst);
                    media.switch_requested.store(false, SeqCst);
                }
                VoidStatus::Ok
            }
            Ok(false) => {
                // Dropped: the circuit is backed up. If it carried video, the
                // rest of that unit is worthless to the other end.
                if sending_video {
                    if let Ok(mut lane) = media.outgoing_video.lock() {
                        lane.note_dropped(&slice);
                    }
                }
                VoidStatus::Ok
            }
            Err(_) => {
                media.close();
                VoidStatus::Offline
            }
        }
    })
}

/// Receive and decrypt one audio frame, waiting up to two seconds.
///
/// Writes audio to `out_audio` only for [`VoidMediaRecv::Audio`]; free it with
/// [`void_free_bytes`]. Returns [`VoidMediaRecv::Closed`] once the connection
/// is gone or [`void_call_media_close`] was called — end the call then.
///
/// Call it from one receiving thread. It never waits on a send.
///
/// # Safety
/// `media` must be valid and `out_audio` a valid output pointer.
#[no_mangle]
pub unsafe extern "C" fn void_call_media_recv(
    media: *mut VoidCallMedia,
    out_audio: *mut VoidBytes,
) -> VoidMediaRecv {
    if media.is_null() || out_audio.is_null() {
        return VoidMediaRecv::Closed;
    }
    *out_audio = VoidBytes::empty();
    catch_unwind(AssertUnwindSafe(|| {
        let media = retain(media as *const VoidCallMedia);
        let Ok(mut receiving) = media.receiving.lock() else {
            return VoidMediaRecv::Closed;
        };
        let (reader, opener, depacketizer) = &mut *receiving;
        match reader.recv_frame(&media.closed) {
            Ok(Some(frame)) => match opener.open_av(&frame) {
                Ok(opened) => {
                    use std::sync::atomic::Ordering::SeqCst;
                    use void_proto::call::{control, MediaMode};
                    if opened.control & control::CAN_SWITCH != 0 {
                        media.peer_can_switch.store(true, SeqCst);
                    }
                    if opened.control & control::WANTS_KEYFRAME != 0 {
                        media.peer_wants_keyframe.store(true, SeqCst);
                    }
                    if opener.mode() == MediaMode::Video {
                        accept_video(&media, depacketizer, opened.seq, &opened.video);
                    } else if opened.control & control::SWITCH_TO_VIDEO != 0 {
                        // Their last audio-size frame: read video-size ones
                        // from the next on, as they now send.
                        opener.set_mode(MediaMode::Video);
                        reader.set_mode(MediaMode::Video);
                        media.receives_video.store(true, SeqCst);
                    }
                    if opened.audio.is_empty() {
                        VoidMediaRecv::Silence
                    } else {
                        *out_audio = VoidBytes::from_vec(opened.audio);
                        VoidMediaRecv::Audio
                    }
                }
                // A frame that does not authenticate, or a replay: play
                // nothing, keep listening.
                Err(_) => VoidMediaRecv::Nothing,
            },
            Ok(None) => VoidMediaRecv::Nothing,
            Err(_) => {
                media.close();
                VoidMediaRecv::Closed
            }
        }
    }))
    .unwrap_or(VoidMediaRecv::Closed)
}

/// Feed one opened frame's video slice to the depacketizer, move any whole
/// units out to where the platform takes them, and publish what the other end
/// said.
fn accept_video(
    media: &VoidCallMedia,
    depacketizer: &mut void_proto::video::Depacketizer,
    seq: u32,
    slice: &[u8],
) {
    use std::sync::atomic::Ordering;
    depacketizer.push(seq, slice);
    if depacketizer.take_keyframe_request() {
        media.peer_wants_keyframe.store(true, Ordering::SeqCst);
    }
    media
        .peer_camera_off
        .store(depacketizer.peer_camera_off(), Ordering::SeqCst);
    if let Ok(mut waiting) = media.incoming_video.lock() {
        while let Some(unit) = depacketizer.take_unit() {
            waiting.push_back(unit);
        }
        if waiting.len() > MAX_WAITING_VIDEO_UNITS {
            // Nobody is decoding. Throw it all away and start again from a
            // keyframe rather than hand a decoder a gap later.
            waiting.clear();
            depacketizer.restart();
        }
    }
    media
        .awaiting_keyframe
        .store(depacketizer.awaiting_keyframe(), Ordering::SeqCst);
}

/// Hand one encoded video unit to a video call's outgoing lane.
///
/// `data` is the platform encoder's output for one frame — H.264 Annex B,
/// parameter sets in front of every keyframe, by agreement between the
/// platforms; this crate never parses it. `rotation` is quarter turns
/// clockwise to display it upright. Returns `Ok` when queued and `Failed`
/// when dropped — the lane is a second behind, or the unit is too large — in
/// which case the next unit must be a keyframe, as
/// [`void_call_video_needs_keyframe`] then says. `BadArgument` in a voice
/// call.
///
/// Call from the encoder's thread; it never waits on the network.
///
/// # Safety
/// `media` must be valid and `data` valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn void_call_video_push(
    media: *const VoidCallMedia,
    data: *const u8,
    len: usize,
    keyframe: bool,
    rotation: u8,
    timestamp_ms: u32,
) -> VoidStatus {
    if media.is_null() || data.is_null() || len == 0 {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let media = retain(media);
        if !media.takes_video() || rotation > 3 {
            return VoidStatus::BadArgument;
        }
        if media.is_closed() {
            return VoidStatus::Offline;
        }
        let unit = void_proto::video::VideoUnit {
            keyframe,
            rotation,
            timestamp_ms,
            data: std::slice::from_raw_parts(data, len).to_vec(),
        };
        let Ok(mut lane) = media.outgoing_video.lock() else {
            return VoidStatus::Internal;
        };
        match lane.push(&unit) {
            void_proto::video::Push::Queued => VoidStatus::Ok,
            void_proto::video::Push::Dropped => VoidStatus::Failed,
        }
    })
}

/// Take the next whole video unit the other end sent, if one is waiting.
/// Never blocks. Units come out in order, and never one whose reference was
/// lost — after a gap, nothing until the next keyframe.
///
/// # Safety
/// `media` must be valid; the outputs must be valid pointers. Free `out_data`
/// with [`void_free_bytes`].
#[no_mangle]
pub unsafe extern "C" fn void_call_video_take(
    media: *const VoidCallMedia,
    out_data: *mut VoidBytes,
    out_keyframe: *mut bool,
    out_rotation: *mut u8,
    out_timestamp_ms: *mut u32,
) -> bool {
    if media.is_null()
        || out_data.is_null()
        || out_keyframe.is_null()
        || out_rotation.is_null()
        || out_timestamp_ms.is_null()
    {
        return false;
    }
    *out_data = VoidBytes::empty();
    catch_unwind(AssertUnwindSafe(|| {
        let media = retain(media);
        let Ok(mut waiting) = media.incoming_video.lock() else {
            return false;
        };
        match waiting.pop_front() {
            Some(unit) => {
                *out_keyframe = unit.keyframe;
                *out_rotation = unit.rotation;
                *out_timestamp_ms = unit.timestamp_ms;
                *out_data = VoidBytes::from_vec(unit.data);
                true
            }
            None => false,
        }
    }))
    .unwrap_or(false)
}

/// Whether the platform's next encoded frame should be a keyframe: something
/// was dropped, or the other end asked and none is on its way. Ask before each
/// frame is encoded.
///
/// # Safety
/// `media` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_call_video_needs_keyframe(media: *const VoidCallMedia) -> bool {
    if media.is_null() {
        return false;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let media = retain(media);
        if !media.takes_video() {
            return false;
        }
        let asked = media
            .peer_wants_keyframe
            .swap(false, std::sync::atomic::Ordering::SeqCst);
        media
            .outgoing_video
            .lock()
            .map(|lane| lane.needs_keyframe(asked))
            .unwrap_or(false)
    }))
    .unwrap_or(false)
}

/// Tell the other end this end's camera is on or off, so it shows a
/// placeholder rather than the last picture frozen. Inside the encryption, and
/// the frames are the same size either way.
///
/// # Safety
/// `media` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_call_video_set_camera(media: *const VoidCallMedia, on: bool) {
    if media.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let media = retain(media);
        let lane = media.outgoing_video.lock();
        if let Ok(mut lane) = lane {
            lane.set_camera_off(!on);
        }
    }));
}

/// Whether the other end says its camera is off.
///
/// # Safety
/// `media` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_call_video_peer_camera_off(media: *const VoidCallMedia) -> bool {
    if media.is_null() {
        return false;
    }
    catch_unwind(AssertUnwindSafe(|| {
        retain(media)
            .peer_camera_off
            .load(std::sync::atomic::Ordering::SeqCst)
    }))
    .unwrap_or(false)
}

/// Whether the other end can take a switch to video in the middle of a voice
/// call (D-041). Unknown — false — until its first frame arrives; always false
/// for a client from before switching, whose calls stay voice calls.
///
/// # Safety
/// `media` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_call_media_peer_can_switch(media: *const VoidCallMedia) -> bool {
    if media.is_null() {
        return false;
    }
    catch_unwind(AssertUnwindSafe(|| {
        retain(media)
            .peer_can_switch
            .load(std::sync::atomic::Ordering::SeqCst)
    }))
    .unwrap_or(false)
}

/// Start sending video on a voice call (D-041): from the next frame with room
/// to say so, this end's frames are video-call size, and the video entry
/// points take units. `Ok` once that is under way, or at once in a video
/// call; `Failed` if the other end cannot take the switch. There is no way
/// back for the call: turning the camera off afterwards keeps the frames the
/// size they are, as in any video call.
///
/// # Safety
/// `media` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_call_video_start_sending(media: *const VoidCallMedia) -> VoidStatus {
    if media.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        use std::sync::atomic::Ordering::SeqCst;
        let media = retain(media);
        if media.is_closed() {
            return VoidStatus::Offline;
        }
        if media.sends_video.load(SeqCst) {
            return VoidStatus::Ok;
        }
        if !media.peer_can_switch.load(SeqCst) {
            return VoidStatus::Failed;
        }
        media.switch_requested.store(true, SeqCst);
        VoidStatus::Ok
    })
}

/// Whether this end sends video-call-size frames.
///
/// # Safety
/// `media` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_call_media_sends_video(media: *const VoidCallMedia) -> bool {
    if media.is_null() {
        return false;
    }
    catch_unwind(AssertUnwindSafe(|| {
        retain(media)
            .sends_video
            .load(std::sync::atomic::Ordering::SeqCst)
    }))
    .unwrap_or(false)
}

/// Whether the other end sends video-call-size frames — whose camera may
/// still be off; [`void_call_video_peer_camera_off`] says.
///
/// # Safety
/// `media` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_call_media_receives_video(media: *const VoidCallMedia) -> bool {
    if media.is_null() {
        return false;
    }
    catch_unwind(AssertUnwindSafe(|| {
        retain(media)
            .receives_video
            .load(std::sync::atomic::Ordering::SeqCst)
    }))
    .unwrap_or(false)
}

/// What the user must also be told before a video call, as UTF-8 bytes. See
/// `void_proto::call::VIDEO_CALL_DISCLOSURE`.
///
/// # Safety
/// Free the result with [`void_free_bytes`].
#[no_mangle]
pub extern "C" fn void_call_video_disclosure() -> VoidBytes {
    guard_bytes(|| VoidBytes::from_vec(void_proto::call::VIDEO_CALL_DISCLOSURE.as_bytes().to_vec()))
}

/// Close a call's media connection: a blocked [`void_call_media_recv`] returns
/// `Closed` within about a tenth of a second, and later sends are refused.
/// Hang up with this, join the audio threads, then free.
///
/// # Safety
/// `media` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_call_media_close(media: *const VoidCallMedia) {
    if media.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        retain(media).close();
    }));
}

/// Release a call's media connection. Closes it first; the connection and its
/// keys are dropped once nothing is using them.
///
/// # Safety
/// `media` must have come from [`void_call_host_accept`] or
/// [`void_call_media_connect`] and must not be used after.
#[no_mangle]
pub unsafe extern "C" fn void_call_media_free(media: *mut VoidCallMedia) {
    if media.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let media = std::sync::Arc::from_raw(media as *const VoidCallMedia);
        media.close();
        drop(media);
    }));
}

/// Largest encoded audio frame one media frame can carry.
#[no_mangle]
pub extern "C" fn void_call_media_payload_len() -> usize {
    void_proto::call::MEDIA_PAYLOAD_LEN
}

/// How often the platform should emit a media frame, in milliseconds.
#[no_mangle]
pub extern "C" fn void_call_media_frame_ms() -> u64 {
    void_proto::call::MEDIA_FRAME_MS
}

/// The virtual port a call's onion service listens on.
#[no_mangle]
pub extern "C" fn void_call_port() -> u16 {
    void_tor::call::CALL_PORT
}

/// What the user must be told before a call connects, as UTF-8 bytes.
///
/// Comes from the core rather than being retyped in Swift and Kotlin, for the
/// same reason [`void_text_duress_disclosure`] does: two copies are two
/// chances for someone to soften it. See `void_proto::call::CALL_DISCLOSURE`,
/// including why it does not claim location exposure.
///
/// # Safety
/// Free the result with [`void_free_bytes`].
#[no_mangle]
pub extern "C" fn void_call_disclosure() -> VoidBytes {
    guard_bytes(|| VoidBytes::from_vec(void_proto::call::CALL_DISCLOSURE.as_bytes().to_vec()))
}

/// Place a call to a contact whose onion service is already publishing — a
/// video call if `video`.
///
/// Writes the call id (16 bytes) and media secret (32 bytes) the platform
/// needs for [`void_call_host_accept`]. `now` is in seconds: the offer carries
/// it, so an offer that reaches the callee too late to be live is shown as
/// missed instead of ringing.
///
/// # Safety
/// `engine` must be valid. `fingerprint` must point to 32 readable bytes,
/// `onion_address` must be NUL-terminated UTF-8, and `out_call_id` /
/// `out_media_secret` must point to 16 and 32 writable bytes.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn void_engine_place_call(
    engine: *mut VoidEngine,
    fingerprint: *const u8,
    onion_address: *const c_char,
    port: u16,
    video: bool,
    now: u64,
    out_call_id: *mut u8,
    out_media_secret: *mut u8,
) -> VoidStatus {
    if engine.is_null()
        || fingerprint.is_null()
        || onion_address.is_null()
        || out_call_id.is_null()
        || out_media_secret.is_null()
    {
        return VoidStatus::BadArgument;
    }
    if !plausible_seconds(now) {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(address) = CStr::from_ptr(onion_address).to_str() else {
            return VoidStatus::BadArgument;
        };
        let mut fp = [0u8; 32];
        fp.copy_from_slice(std::slice::from_raw_parts(fingerprint, 32));
        let Ok(mut engine_guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match engine_guard.place_call(&fp, address, port, video, now) {
            Ok(call) => {
                std::ptr::copy_nonoverlapping(call.call_id.as_ptr(), out_call_id, 16);
                std::ptr::copy_nonoverlapping(call.media_secret.as_ptr(), out_media_secret, 32);
                VoidStatus::Ok
            }
            Err(e) => client_status(e),
        }
    })
}

/// Add a contact to the call this engine placed, making it a group call
/// (D-053), given another onion service published for their leg. Writes the
/// leg's call id and media secret, as [`void_engine_place_call`] does.
/// `TooLarge` when the call is full; `Failed` when this engine is not hosting
/// a call, or they are on it already.
///
/// # Safety
/// As [`void_engine_place_call`].
#[no_mangle]
pub unsafe extern "C" fn void_engine_add_to_call(
    engine: *mut VoidEngine,
    fingerprint: *const u8,
    onion_address: *const c_char,
    port: u16,
    now: u64,
    out_call_id: *mut u8,
    out_media_secret: *mut u8,
) -> VoidStatus {
    if engine.is_null()
        || fingerprint.is_null()
        || onion_address.is_null()
        || out_call_id.is_null()
        || out_media_secret.is_null()
        || !plausible_seconds(now)
    {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let Ok(address) = CStr::from_ptr(onion_address).to_str() else {
            return VoidStatus::BadArgument;
        };
        let mut fp = [0u8; 32];
        fp.copy_from_slice(std::slice::from_raw_parts(fingerprint, 32));
        let Ok(mut engine_guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match engine_guard.add_to_call(&fp, address, port, now) {
            Ok(call) => {
                std::ptr::copy_nonoverlapping(call.call_id.as_ptr(), out_call_id, 16);
                std::ptr::copy_nonoverlapping(call.media_secret.as_ptr(), out_media_secret, 32);
                VoidStatus::Ok
            }
            Err(e) => client_status(e),
        }
    })
}

/// How many more people the call this engine hosts can take: 0 if it is not
/// hosting one, or it is full (D-053).
///
/// # Safety
/// `engine` must be valid.
#[no_mangle]
pub unsafe extern "C" fn void_engine_call_room(engine: *const VoidEngine) -> u32 {
    if engine.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| match (*engine).inner.lock() {
        Ok(guard) => guard.call_room() as u32,
        Err(_) => 0,
    }))
    .unwrap_or(0)
}

/// The caller's side has seen the callee's first authenticated media frame
/// ([`VoidMediaRecv::Audio`] or [`VoidMediaRecv::Silence`]): the call is
/// answered. Stops the ring timer without waiting for the relayed answer.
///
/// # Safety
/// `engine` must be valid and `fingerprint` must point to 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_mark_call_connected(
    engine: *mut VoidEngine,
    fingerprint: *const u8,
) -> VoidStatus {
    if engine.is_null() || fingerprint.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let mut fp = [0u8; 32];
        fp.copy_from_slice(std::slice::from_raw_parts(fingerprint, 32));
        let Ok(mut engine_guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        if engine_guard.mark_call_connected(&fp) {
            VoidStatus::Ok
        } else {
            VoidStatus::Failed
        }
    })
}

/// Answer an incoming call, writing back what the media connection needs —
/// including whether the offer was for a video call.
///
/// # Safety
/// As [`void_engine_place_call`], plus `out_address` receives the caller's
/// onion address as UTF-8 bytes to be freed with [`void_free_bytes`].
#[no_mangle]
pub unsafe extern "C" fn void_engine_answer_call(
    engine: *mut VoidEngine,
    fingerprint: *const u8,
    out_call_id: *mut u8,
    out_media_secret: *mut u8,
    out_address: *mut VoidBytes,
    out_port: *mut u16,
    out_video: *mut bool,
) -> VoidStatus {
    if engine.is_null()
        || fingerprint.is_null()
        || out_call_id.is_null()
        || out_media_secret.is_null()
        || out_address.is_null()
        || out_port.is_null()
        || out_video.is_null()
    {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let mut fp = [0u8; 32];
        fp.copy_from_slice(std::slice::from_raw_parts(fingerprint, 32));
        let Ok(mut engine_guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match engine_guard.answer_call(&fp) {
            Ok(call) => {
                std::ptr::copy_nonoverlapping(call.call_id.as_ptr(), out_call_id, 16);
                std::ptr::copy_nonoverlapping(call.media_secret.as_ptr(), out_media_secret, 32);
                *out_address = VoidBytes::from_vec(call.onion_address.as_bytes().to_vec());
                *out_port = call.port;
                *out_video = call.video;
                VoidStatus::Ok
            }
            Err(e) => client_status(e),
        }
    })
}

/// End a call — hang up, decline, or report failure.
///
/// # Safety
/// `engine` must be valid and `fingerprint` must point to 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn void_engine_end_call(
    engine: *mut VoidEngine,
    fingerprint: *const u8,
    reason: VoidCallEndReason,
) -> VoidStatus {
    if engine.is_null() || fingerprint.is_null() {
        return VoidStatus::BadArgument;
    }
    guard(|| {
        let mut fp = [0u8; 32];
        fp.copy_from_slice(std::slice::from_raw_parts(fingerprint, 32));
        let Ok(mut engine_guard) = (*engine).inner.lock() else {
            return VoidStatus::Internal;
        };
        match engine_guard.end_call(&fp, reason.to_proto()) {
            Ok(()) => VoidStatus::Ok,
            Err(e) => client_status(e),
        }
    })
}

/// Drain everything that has happened to calls since the last drain.
///
/// Layout, repeated per event:
///
/// ```text
///   u8(kind)              1 = incoming, 2 = answered, 3 = ended, 4 = missed,
///                         5 = roster
///   raw(fingerprint : 32)
///   raw(call_id : 16)
///   u8(end_reason)        0 unless kind == 3
///   u32 LE(address_len)
///   raw(address)          the caller's address for kind 1; for kind 5 the
///                         roster: u8(n) || n × (raw(fp : 32) || u8(len) ||
///                         name); otherwise empty
///   u16 LE(port)          0 unless kind == 1
///   u8(flags)             bit 0: a video call (kinds 1 and 2);
///                         bit 1: a leg of a group call (kind 1, D-053)
/// ```
///
/// "Missed" is a call that never rang here: it arrived too late to be live,
/// or this device was already on a call. Show it in the conversation.
///
/// The media secret is deliberately **not** in this encoding. It is fetched
/// separately by answering, so that a routine event poll never copies key
/// material into a platform-allocated buffer this crate cannot zeroize.
///
/// # Safety
/// `engine` must be valid. Free the result with [`void_free_bytes`].
#[no_mangle]
pub unsafe extern "C" fn void_engine_take_call_events(engine: *mut VoidEngine) -> VoidBytes {
    if engine.is_null() {
        return VoidBytes::empty();
    }
    guard_bytes(|| {
        let Ok(mut engine_guard) = (*engine).inner.lock() else {
            return VoidBytes::empty();
        };
        VoidBytes::from_vec(encode_call_events(&engine_guard.take_call_events()))
    })
}

fn encode_call_events(events: &[void_client::engine::CallEvent]) -> Vec<u8> {
    use void_client::engine::CallEvent;
    let mut out = Vec::new();
    for event in events {
        let roster;
        #[allow(clippy::type_complexity)]
        let (kind, peer, call_id, reason, address, port, flags): (
            u8,
            &[u8; 32],
            &[u8; 16],
            u8,
            &[u8],
            u16,
            u8,
        ) = match event {
            CallEvent::Incoming(call) => (
                1,
                &call.peer,
                &call.call_id,
                0,
                call.onion_address.as_bytes(),
                call.port,
                u8::from(call.video) | (u8::from(call.group) << 1),
            ),
            CallEvent::Answered(call) => (
                2,
                &call.peer,
                &call.call_id,
                0,
                &[],
                0,
                u8::from(call.video),
            ),
            CallEvent::Roster {
                contact_fingerprint,
                call_id,
                members,
            } => {
                let mut bytes = vec![members.len() as u8];
                for (fp, name) in members {
                    let name = &name.as_bytes()[..name.len().min(255)];
                    bytes.extend_from_slice(fp);
                    bytes.push(name.len() as u8);
                    bytes.extend_from_slice(name);
                }
                roster = bytes;
                (5, contact_fingerprint, call_id, 0, &roster[..], 0, 0)
            }
            CallEvent::Ended {
                contact_fingerprint,
                call_id,
                reason,
            } => (
                3,
                contact_fingerprint,
                call_id,
                VoidCallEndReason::from_proto(*reason),
                &[],
                0,
                0,
            ),
            CallEvent::Missed {
                contact_fingerprint,
                call_id,
            } => (4, contact_fingerprint, call_id, 0, &[], 0, 0),
        };
        out.push(kind);
        out.extend_from_slice(peer);
        out.extend_from_slice(call_id);
        out.push(reason);
        out.extend_from_slice(&(address.len() as u32).to_le_bytes());
        out.extend_from_slice(address);
        out.extend_from_slice(&port.to_le_bytes());
        out.push(flags);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_lifecycle_does_not_leak_or_crash() {
        let mut engine: *mut VoidEngine = std::ptr::null_mut();
        unsafe {
            assert_eq!(void_engine_new(&mut engine), VoidStatus::Ok);
            assert!(!engine.is_null());
            void_engine_free(engine);
            // Freeing null must be a no-op, not a crash.
            void_engine_free(std::ptr::null_mut());
        }
    }

    /// A fresh data directory for one test, removed by the caller.
    fn temp_data_dir(label: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("void-ffi-open-test-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    unsafe fn open(dir: &std::path::Path, kek: &[u8; 32]) -> (VoidStatus, *mut VoidEngine) {
        let dir_c = std::ffi::CString::new(dir.to_str().unwrap()).unwrap();
        let mut engine: *mut VoidEngine = std::ptr::null_mut();
        let status = void_engine_open(
            dir_c.as_ptr(),
            kek.as_ptr(),
            VoidVaultBacking::Software,
            0,
            &mut engine,
        );
        (status, engine)
    }

    #[test]
    fn an_engine_opened_twice_with_the_same_key_keeps_its_identity() {
        // The apps used to call void_engine_new at every launch, so every
        // launch was a new identity and every contact was gone.
        let dir = temp_data_dir("same-key");
        let kek = [42u8; 32];
        unsafe {
            let (status, first) = open(&dir, &kek);
            assert_eq!(status, VoidStatus::Ok);
            let fingerprint = (*first).inner.lock().unwrap().fingerprint();
            assert!((*first).inner.lock().unwrap().is_persisted());
            void_engine_free(first);

            let (status, second) = open(&dir, &kek);
            assert_eq!(status, VoidStatus::Ok);
            assert_eq!(
                (*second).inner.lock().unwrap().fingerprint(),
                fingerprint,
                "reopening must restore the same identity, not generate a new one"
            );
            void_engine_free(second);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_wrong_key_reports_locked_and_replaces_nothing() {
        let dir = temp_data_dir("wrong-key");
        unsafe {
            let (status, first) = open(&dir, &[1u8; 32]);
            assert_eq!(status, VoidStatus::Ok);
            let fingerprint = (*first).inner.lock().unwrap().fingerprint();
            void_engine_free(first);

            let (status, engine) = open(&dir, &[2u8; 32]);
            assert_eq!(status, VoidStatus::Locked);
            assert!(engine.is_null());

            // Nothing was overwritten: the right key still opens the original.
            let (status, again) = open(&dir, &[1u8; 32]);
            assert_eq!(status, VoidStatus::Ok);
            assert_eq!((*again).inner.lock().unwrap().fingerprint(), fingerprint);
            void_engine_free(again);

            let mut out: *mut VoidEngine = std::ptr::null_mut();
            assert_eq!(
                void_engine_open(
                    std::ptr::null(),
                    [0u8; 32].as_ptr(),
                    VoidVaultBacking::Software,
                    0,
                    &mut out
                ),
                VoidStatus::BadArgument
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stored_message_encoding_matches_its_documented_layout() {
        use void_proto::attachment::{Attachment, AttachmentSecrets};
        use void_store::model::{DeliveryState, Direction, StoredMessage};
        let secrets = AttachmentSecrets::generate().unwrap();
        let attachment =
            Attachment::new(&secrets, 4321, "a.png", "image/png", 640, 480, "cap").unwrap();
        let blob = attachment.blob_id();
        let encoded = encode_stored_messages(
            &[
                (
                    11,
                    StoredMessage {
                        contact_fingerprint: [1u8; 32],
                        direction: Direction::Outgoing,
                        timestamp: 1_700_000_000,
                        body: "sent".to_string(),
                        delivery: DeliveryState::Deposited,
                        attachment: None,
                        group_post: None,
                        notice: false,
                        peer_ref: None,
                    },
                ),
                (
                    12,
                    StoredMessage {
                        contact_fingerprint: [1u8; 32],
                        direction: Direction::Incoming,
                        timestamp: 1_700_000_060,
                        body: "cap".to_string(),
                        delivery: DeliveryState::Received,
                        attachment: Some(attachment),
                        group_post: None,
                        notice: false,
                        peer_ref: None,
                    },
                ),
            ],
            |id| *id == blob,
            |_| String::new(),
        );
        // Decode it the way Swift and Kotlin do.
        let mut pos = 0;
        let mut take = |n: usize| {
            let out = encoded[pos..pos + n].to_vec();
            pos += n;
            out
        };
        let mut decoded = Vec::new();
        for _ in 0..2 {
            let id = u64::from_le_bytes(take(8).try_into().unwrap());
            let direction = take(1)[0];
            let delivery = take(1)[0];
            let timestamp = u64::from_le_bytes(take(8).try_into().unwrap());
            let len = u32::from_le_bytes(take(4).try_into().unwrap()) as usize;
            let text = String::from_utf8(take(len)).unwrap();
            let kind = take(1)[0];
            let mut file = None;
            if kind == 1 {
                let file_id = take(16);
                let size = u64::from_le_bytes(take(8).try_into().unwrap());
                let width = u16::from_le_bytes(take(2).try_into().unwrap());
                let height = u16::from_le_bytes(take(2).try_into().unwrap());
                let name_len = u16::from_le_bytes(take(2).try_into().unwrap()) as usize;
                let name = String::from_utf8(take(name_len)).unwrap();
                let mime_len = u16::from_le_bytes(take(2).try_into().unwrap()) as usize;
                let mime = String::from_utf8(take(mime_len)).unwrap();
                let local = take(1)[0];
                file = Some((file_id, size, width, height, name, mime, local));
            }
            assert_eq!(take(1)[0], 0, "neither is a group message");
            decoded.push((id, direction, delivery, timestamp, text, kind, file));
        }
        assert_eq!(pos, encoded.len(), "nothing left over");
        assert_eq!(
            decoded[0],
            (11, 1, 1, 1_700_000_000, "sent".to_string(), 0, None)
        );
        assert_eq!(
            decoded[1],
            (
                12,
                2,
                4,
                1_700_000_060,
                "cap".to_string(),
                1,
                Some((
                    blob.to_vec(),
                    4321,
                    640,
                    480,
                    "a.png".to_string(),
                    "image/png".to_string(),
                    1
                ))
            )
        );
    }

    /// A data directory with a file to send in it.
    fn file_to_send(dir: &std::path::Path, name: &str, bytes: &[u8]) -> std::ffi::CString {
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        std::ffi::CString::new(path.to_str().unwrap()).unwrap()
    }

    #[test]
    fn a_prepared_attachment_is_sealed_on_disk_and_opens_again() {
        let dir = temp_data_dir("attachment-roundtrip");
        let file: Vec<u8> = (0..20_000u32).map(|i| (i * 7 % 256) as u8).collect();
        unsafe {
            let (status, engine) = open(&dir, &[5u8; 32]);
            assert_eq!(status, VoidStatus::Ok);
            let source = file_to_send(&dir.join("outbox"), "report.pdf", &file);
            let mut handle: *mut VoidAttachment = std::ptr::null_mut();
            assert_eq!(
                void_engine_prepare_attachment(
                    engine,
                    source.as_ptr(),
                    b"../report.pdf".as_ptr(),
                    13,
                    b"application/pdf".as_ptr(),
                    15,
                    0,
                    0,
                    std::ptr::null(),
                    0,
                    &mut handle,
                ),
                VoidStatus::Ok
            );
            let mut id = [0u8; 16];
            assert_eq!(void_attachment_id(handle, id.as_mut_ptr()), VoidStatus::Ok);
            assert_eq!(
                (*handle).attachment.name,
                "report.pdf",
                "the path was stripped"
            );

            // What is on disk is sealed: the file's bytes appear nowhere in it.
            let sealed = std::fs::read(sealed_copy_path(&dir.join(ATTACHMENTS_DIR), &id)).unwrap();
            assert_eq!(
                sealed.len(),
                (*handle).attachment.data_chunks() as usize
                    * void_proto::attachment::SEALED_CHUNK_LEN
            );
            assert!(!sealed.windows(64).any(|w| w == &file[1000..1064]));
            assert!((*handle).has_whole_copy());

            // Until it is sent, no message points at it, so nothing opens it.
            let mut out = VoidBytes::empty();
            assert_eq!(
                void_engine_attachment_read(engine, id.as_ptr(), &mut out),
                VoidStatus::Failed
            );
            void_attachment_free(handle);
            void_engine_free(engine);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_attachment_too_large_to_send_is_refused_before_anything_is_written() {
        let dir = temp_data_dir("attachment-too-large");
        unsafe {
            let (_, engine) = open(&dir, &[6u8; 32]);
            let path = dir.join("huge.bin");
            let f = std::fs::File::create(&path).unwrap();
            f.set_len(void_attachment_max_bytes() + 1).unwrap();
            let source = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
            let mut handle: *mut VoidAttachment = std::ptr::null_mut();
            assert_eq!(
                void_engine_prepare_attachment(
                    engine,
                    source.as_ptr(),
                    b"huge.bin".as_ptr(),
                    8,
                    std::ptr::null(),
                    0,
                    0,
                    0,
                    std::ptr::null(),
                    0,
                    &mut handle,
                ),
                VoidStatus::TooLarge
            );
            assert!(handle.is_null());
            let entries = std::fs::read_dir(dir.join(ATTACHMENTS_DIR))
                .unwrap()
                .count();
            assert_eq!(entries, 0);
            void_engine_free(engine);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hex_ids_roundtrip_and_strangers_are_ignored() {
        let id = [0xABu8; 16];
        assert_eq!(parse_hex_id(&hex_id(&id)), Some(id));
        assert_eq!(parse_hex_id("not hex at all, not even close!!"), None);
        assert_eq!(parse_hex_id("abcd"), None);
    }

    #[test]
    fn duress_removes_every_sealed_attachment_too() {
        let dir = temp_data_dir("attachment-duress");
        unsafe {
            let (_, engine) = open(&dir, &[7u8; 32]);
            let source = file_to_send(&dir.join("outbox"), "a.txt", b"secret plans");
            let mut handle: *mut VoidAttachment = std::ptr::null_mut();
            assert_eq!(
                void_engine_prepare_attachment(
                    engine,
                    source.as_ptr(),
                    b"a.txt".as_ptr(),
                    5,
                    b"text/plain".as_ptr(),
                    10,
                    0,
                    0,
                    std::ptr::null(),
                    0,
                    &mut handle,
                ),
                VoidStatus::Ok
            );
            void_attachment_free(handle);
            assert_eq!(
                std::fs::read_dir(dir.join(ATTACHMENTS_DIR))
                    .unwrap()
                    .count(),
                1
            );
            assert_eq!(void_engine_duress_destroy(engine), VoidStatus::Ok);
            assert!(!dir.join(ATTACHMENTS_DIR).exists());
            void_engine_free(engine);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn video_entry_points_refuse_null_and_voice_calls() {
        unsafe {
            let mut out = VoidBytes::empty();
            let (mut keyframe, mut rotation, mut ts) = (false, 0u8, 0u32);
            assert!(!void_call_video_take(
                std::ptr::null(),
                &mut out,
                &mut keyframe,
                &mut rotation,
                &mut ts
            ));
            assert_eq!(
                void_call_video_push(std::ptr::null(), [1u8].as_ptr(), 1, true, 0, 0),
                VoidStatus::BadArgument
            );
            assert!(!void_call_video_needs_keyframe(std::ptr::null()));
            assert!(!void_call_video_peer_camera_off(std::ptr::null()));
            void_call_video_set_camera(std::ptr::null(), false);
            let text = void_call_video_disclosure();
            assert!(
                std::str::from_utf8(std::slice::from_raw_parts(text.data, text.len))
                    .unwrap()
                    .contains("bigger stream")
            );
            void_free_bytes(text);
        }
    }

    #[test]
    fn pin_verifier_classifies_unlock_duress_and_wrong() {
        let salt = b"a fixed test salt";
        let mut verifier: *mut VoidPinVerifier = std::ptr::null_mut();
        unsafe {
            assert_eq!(
                void_pin_verifier_new(
                    b"1234".as_ptr(),
                    4,
                    b"0000".as_ptr(),
                    4,
                    salt.as_ptr(),
                    salt.len(),
                    &mut verifier,
                ),
                VoidStatus::Ok
            );
            assert!(!verifier.is_null());

            assert_eq!(
                void_pin_check(verifier, b"1234".as_ptr(), 4),
                VoidPinOutcome::Unlock
            );
            assert_eq!(
                void_pin_check(verifier, b"0000".as_ptr(), 4),
                VoidPinOutcome::Duress
            );
            assert_eq!(
                void_pin_check(verifier, b"9999".as_ptr(), 4),
                VoidPinOutcome::Wrong
            );

            void_pin_verifier_free(verifier);
            void_pin_verifier_free(std::ptr::null_mut());
        }
    }

    #[test]
    fn pin_verifier_without_a_duress_pin_never_reports_duress() {
        let salt = b"another test salt";
        let mut verifier: *mut VoidPinVerifier = std::ptr::null_mut();
        unsafe {
            assert_eq!(
                void_pin_verifier_new(
                    b"1234".as_ptr(),
                    4,
                    std::ptr::null(),
                    0,
                    salt.as_ptr(),
                    salt.len(),
                    &mut verifier,
                ),
                VoidStatus::Ok
            );
            assert_eq!(
                void_pin_check(verifier, b"anything".as_ptr(), 8),
                VoidPinOutcome::Wrong
            );
            void_pin_verifier_free(verifier);
        }
    }

    #[test]
    fn duress_destroy_wipes_the_engine_across_the_boundary() {
        let mut engine: *mut VoidEngine = std::ptr::null_mut();
        unsafe {
            assert_eq!(void_engine_new(&mut engine), VoidStatus::Ok);
            assert_eq!(void_engine_duress_destroy(engine), VoidStatus::Ok);
            assert!((*engine).inner.lock().unwrap().contacts().is_empty());
            // Safe to call again — idempotent, not a use-after-free trap.
            assert_eq!(void_engine_duress_destroy(engine), VoidStatus::Ok);
            void_engine_free(engine);

            assert_eq!(
                void_engine_duress_destroy(std::ptr::null_mut()),
                VoidStatus::BadArgument
            );
        }
    }

    #[test]
    fn null_arguments_produce_errors_not_crashes() {
        unsafe {
            assert_eq!(
                void_engine_new(std::ptr::null_mut()),
                VoidStatus::BadArgument
            );
            let b = void_fingerprint_words(std::ptr::null());
            assert!(b.data.is_null());
            assert_eq!(
                void_fingerprint_matches(std::ptr::null(), 5, std::ptr::null(), 5),
                -1
            );
            assert_eq!(
                void_tor_bootstrap(std::ptr::null(), std::ptr::null(), std::ptr::null_mut()),
                VoidStatus::BadArgument
            );
            assert_eq!(
                void_engine_attach_tor(
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    443
                ),
                VoidStatus::BadArgument
            );
            // Freeing null must be a no-op, not a crash, same as every other
            // free function at this boundary.
            void_tor_free(std::ptr::null_mut());

            assert_eq!(
                void_engine_create_invite(
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                    0,
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                ),
                VoidStatus::BadArgument
            );
            assert_eq!(
                void_engine_cancel_invite(std::ptr::null_mut(), std::ptr::null()),
                VoidStatus::BadArgument
            );
            assert!(void_engine_take_contact_events(std::ptr::null_mut())
                .data
                .is_null());
            assert_eq!(
                void_engine_send(
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                ),
                VoidStatus::BadArgument
            );
            assert!(void_engine_contacts(std::ptr::null()).data.is_null());
            assert_eq!(
                void_engine_mark_verified(std::ptr::null_mut(), std::ptr::null()),
                VoidStatus::BadArgument
            );
        }
    }

    #[test]
    fn received_message_encoding_roundtrips() {
        let a = void_client::engine::ReceivedMessage {
            contact_fingerprint: [7u8; 32],
            text: "hello".to_string(),
            attachment: None,
            author: None,
        };
        let b = void_client::engine::ReceivedMessage {
            contact_fingerprint: [9u8; 32],
            text: "".to_string(),
            attachment: None,
            author: None,
        };
        let encoded = encode_received_messages(&[a, b]);

        // Manually decode, the way Swift will: fingerprint(32) || len(u32 LE) || text.
        let mut pos = 0;
        let mut decoded = Vec::new();
        while pos < encoded.len() {
            let fp = &encoded[pos..pos + 32];
            pos += 32;
            let len = u32::from_le_bytes(encoded[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            let text = std::str::from_utf8(&encoded[pos..pos + len])
                .unwrap()
                .to_string();
            pos += len;
            decoded.push((fp.to_vec(), text));
        }
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0], (vec![7u8; 32], "hello".to_string()));
        assert_eq!(decoded[1], (vec![9u8; 32], String::new()));
    }

    /// One decoded contact event: (kind, invite id, fingerprint, name, first
    /// message).
    type DecodedContactEvent = (u8, [u8; 16], [u8; 32], String, String);

    /// Decode [`void_engine_take_contact_events`]'s layout the way Swift and
    /// Kotlin do.
    fn decode_contact_events(b: &[u8]) -> Vec<DecodedContactEvent> {
        let mut out = Vec::new();
        let mut pos = 0;
        while pos + 1 + 16 + 32 + 2 <= b.len() {
            let kind = b[pos];
            let mut id = [0u8; 16];
            id.copy_from_slice(&b[pos + 1..pos + 17]);
            let mut fp = [0u8; 32];
            fp.copy_from_slice(&b[pos + 17..pos + 49]);
            pos += 49;
            let name_len = u16::from_le_bytes([b[pos], b[pos + 1]]) as usize;
            pos += 2;
            let name = String::from_utf8(b[pos..pos + name_len].to_vec()).unwrap();
            pos += name_len;
            let msg_len = u32::from_le_bytes(b[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            let msg = String::from_utf8(b[pos..pos + msg_len].to_vec()).unwrap();
            pos += msg_len;
            out.push((kind, id, fp, name, msg));
        }
        assert_eq!(pos, b.len(), "the layout must account for every byte");
        out
    }

    #[test]
    fn contact_event_encoding_matches_its_documented_layout() {
        use void_client::engine::ContactEvent;
        let encoded = encode_contact_events(&[
            ContactEvent::Added {
                invite_id: [1u8; 16],
                contact_fingerprint: [2u8; 32],
                name: "Ada".to_string(),
                first_message: "hi".to_string(),
            },
            ContactEvent::InviteExpired {
                invite_id: [3u8; 16],
            },
            ContactEvent::Confirmed {
                contact_fingerprint: [4u8; 32],
            },
        ]);
        let decoded = decode_contact_events(&encoded);
        assert_eq!(
            decoded,
            vec![
                (1, [1u8; 16], [2u8; 32], "Ada".to_string(), "hi".to_string()),
                (2, [3u8; 16], [0u8; 32], String::new(), String::new()),
                (7, [0u8; 16], [4u8; 32], String::new(), String::new()),
            ]
        );
    }

    #[test]
    fn a_full_conversation_works_end_to_end_across_the_ffi_boundary() {
        // Two real engines, wired to each other's transport by a shared
        // in-process relay — the same MemoryTransport void-client's own
        // integration tests use, attached directly to the private engine
        // field since void-ffi has no public "attach a test transport" hook
        // (only void_engine_attach_tor, which needs real Tor). Everything
        // from here on goes through the C ABI, exactly as Swift would call
        // it: invite creation, ticking both sides, draining contact events.
        //
        // Both engines tick on the same schedule throughout, as two phones
        // would, so the inviter is collecting while the handshake is still
        // arriving — the order the apps actually produce.
        use std::sync::{Arc, Mutex};
        use void_client::engine::{Engine, SecurityMode};
        use void_client::transport::MemoryTransport;
        use void_proto::identity::Identity;
        use void_relay::server::{NoPush, Relay};
        use void_relay::store::Config;

        let relay = Arc::new(Relay::new(Config::default(), Box::new(NoPush)));
        let clock = Arc::new(Mutex::new(1_000_000u64));

        // Built directly rather than through `void_engine_new`, which always
        // runs in `SecurityMode::Enforcing` and would refuse the in-memory
        // test transport below — the same reason void-client's own tests use
        // `InsecureForTesting`. Everything downstream of this still goes
        // through the real `unsafe extern "C" fn`s the boundary exposes.
        let alice_engine = Engine::new(
            Identity::from_seeds(&[1u8; 32], &[2u8; 32], &[3u8; 32]),
            Settings::default(),
            Box::new(MemoryTransport::new(Arc::clone(&relay), Arc::clone(&clock))),
            SecurityMode::InsecureForTesting,
            0,
        )
        .unwrap();
        let bob_engine = Engine::new(
            Identity::from_seeds(&[4u8; 32], &[5u8; 32], &[6u8; 32]),
            Settings::default(),
            Box::new(MemoryTransport::new(Arc::clone(&relay), clock)),
            SecurityMode::InsecureForTesting,
            0,
        )
        .unwrap();
        let alice: *mut VoidEngine = Box::into_raw(Box::new(VoidEngine::new(alice_engine, None)));
        let bob: *mut VoidEngine = Box::into_raw(Box::new(VoidEngine::new(bob_engine, None)));

        unsafe {
            let now_secs = 1_000_000u64;
            let relay_hint = b"relay.onion";
            let my_label = b"Bob";
            let contact_label = b"Alice";
            let mut link = VoidBytes::empty();
            let mut invite_id = [0u8; 16];
            assert_eq!(
                void_engine_create_invite(
                    bob,
                    relay_hint.as_ptr(),
                    relay_hint.len(),
                    my_label.as_ptr(),
                    my_label.len(),
                    contact_label.as_ptr(),
                    contact_label.len(),
                    now_secs,
                    3600,
                    &mut link,
                    invite_id.as_mut_ptr(),
                ),
                VoidStatus::Ok
            );
            let link_str = std::str::from_utf8(std::slice::from_raw_parts(link.data, link.len))
                .unwrap()
                .to_string();
            void_free_bytes(link);

            assert!(link_str.len() < 150, "one QR code: {link_str}");
            let link_c = std::ffi::CString::new(link_str).unwrap();
            let mut fetch_id = [0u8; 16];
            assert_eq!(
                void_engine_open_invite(alice, link_c.as_ptr(), now_secs, fetch_id.as_mut_ptr()),
                VoidStatus::Ok
            );

            // Both phones tick: Bob parks the invitation, Alice collects it.
            let tick_both = |t_ms: u64| {
                for engine in [alice, bob] {
                    let mut outcome = VoidTickOutcome::Waiting;
                    let mut msgs = VoidBytes::empty();
                    assert_eq!(
                        void_engine_tick(engine, t_ms, &mut outcome, &mut msgs),
                        VoidStatus::Ok
                    );
                    void_free_bytes(msgs);
                }
            };
            let mut t_ms = now_secs * 1000;
            let mut ready = Vec::new();
            for _ in 0..200u64 {
                tick_both(t_ms);
                let events = void_engine_take_contact_events(alice);
                if events.len > 0 {
                    ready =
                        decode_contact_events(std::slice::from_raw_parts(events.data, events.len));
                }
                void_free_bytes(events);
                if !ready.is_empty() {
                    break;
                }
                t_ms += 5000;
            }
            assert_eq!(ready.len(), 1, "alice must be told the invitation is ready");
            let (kind, id, inviter_fp, inviter_label, _) = ready.remove(0);
            assert_eq!(kind, 3);
            assert_eq!(id, fetch_id);
            assert_eq!(inviter_label, "Bob");
            assert_eq!(inviter_fp, (*bob).inner.lock().unwrap().fingerprint());

            let empty_name = std::ffi::CString::new("").unwrap();
            let msg_c = std::ffi::CString::new("hello across the boundary").unwrap();
            let mut bob_fp = [0u8; 32];
            assert_eq!(
                void_engine_confirm_invite(
                    alice,
                    fetch_id.as_ptr(),
                    empty_name.as_ptr(),
                    msg_c.as_ptr(),
                    t_ms / 1000,
                    bob_fp.as_mut_ptr(),
                ),
                VoidStatus::Ok
            );
            // Confirming it a second time finds nothing: it was used.
            let mut again = [0u8; 32];
            assert_eq!(
                void_engine_confirm_invite(
                    alice,
                    fetch_id.as_ptr(),
                    empty_name.as_ptr(),
                    msg_c.as_ptr(),
                    t_ms / 1000,
                    again.as_mut_ptr(),
                ),
                VoidStatus::Failed
            );

            let mut added = Vec::new();
            for _ in 0..400u64 {
                for engine in [alice, bob] {
                    let mut outcome = VoidTickOutcome::Waiting;
                    let mut msgs = VoidBytes::empty();
                    assert_eq!(
                        void_engine_tick(engine, t_ms, &mut outcome, &mut msgs),
                        VoidStatus::Ok
                    );
                    void_free_bytes(msgs);
                }
                let events = void_engine_take_contact_events(bob);
                if events.len > 0 {
                    added =
                        decode_contact_events(std::slice::from_raw_parts(events.data, events.len));
                }
                void_free_bytes(events);
                if !added.is_empty() {
                    break;
                }
                t_ms += 5000;
            }
            assert_eq!(added.len(), 1, "bob must report exactly one new contact");
            let (kind, id, alice_fp, name, first) = added.remove(0);
            assert_eq!(kind, 1);
            assert_eq!(id, invite_id);
            assert_eq!(alice_fp, (*alice).inner.lock().unwrap().fingerprint());
            assert_eq!(bob_fp, inviter_fp);
            assert_eq!(name, "Alice");
            assert_eq!(first, "hello across the boundary");

            let contacts = void_engine_contacts(bob);
            assert!(contacts.len > 0, "bob must now have alice as a contact");
            void_free_bytes(contacts);

            // Consumed: cancelling it now finds nothing.
            assert_eq!(
                void_engine_cancel_invite(bob, invite_id.as_ptr()),
                VoidStatus::Failed
            );

            void_engine_free(alice);
            void_engine_free(bob);
        }
    }

    /// One end of an in-memory duplex byte stream, for running the relay
    /// protocol without a socket.
    struct Pipe {
        rx: std::sync::mpsc::Receiver<Vec<u8>>,
        tx: std::sync::mpsc::Sender<Vec<u8>>,
        pending: Vec<u8>,
    }

    impl std::io::Read for Pipe {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.pending.is_empty() {
                match self.rx.recv() {
                    Ok(bytes) => self.pending = bytes,
                    Err(_) => return Ok(0),
                }
            }
            let n = buf.len().min(self.pending.len());
            buf[..n].copy_from_slice(&self.pending[..n]);
            self.pending.drain(..n);
            Ok(n)
        }
    }

    impl std::io::Write for Pipe {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.tx
                .send(buf.to_vec())
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A connection to `relay` served on its own thread, as an isolated
    /// circuit would be.
    fn relay_stream(relay: &std::sync::Arc<void_relay::server::Relay>) -> Pipe {
        let (a_tx, b_rx) = std::sync::mpsc::channel();
        let (b_tx, a_rx) = std::sync::mpsc::channel();
        let mut server = Pipe {
            rx: b_rx,
            tx: b_tx,
            pending: Vec::new(),
        };
        let relay = std::sync::Arc::clone(relay);
        std::thread::spawn(move || {
            let _ = void_relay::server::serve_stream(&relay, &mut server);
        });
        Pipe {
            rx: a_rx,
            tx: a_tx,
            pending: Vec::new(),
        }
    }

    #[test]
    fn a_file_crosses_the_boundary_end_to_end() {
        // Two persisted engines and one relay. The file is sealed, uploaded,
        // pointed at through the ratchet, fetched, checked, opened and
        // exported — through the same functions the apps call, with only the
        // Tor circuit replaced by an in-memory stream to the relay.
        use std::sync::{Arc, Mutex};
        use void_client::engine::{Engine, SecurityMode};
        use void_client::transport::MemoryTransport;
        use void_relay::server::{NoPush, Relay};
        use void_relay::store::Config;
        use void_store::db::{Database, FileBackend};

        let relay = Arc::new(Relay::new(Config::default(), Box::new(NoPush)));
        let clock = Arc::new(Mutex::new(1_000_000u64));
        let alice_dir = temp_data_dir("file-e2e-alice");
        let bob_dir = temp_data_dir("file-e2e-bob");
        let persisted = |dir: &std::path::Path| {
            std::fs::create_dir_all(dir).unwrap();
            let vault = void_store::vault::SoftwareVault::from_raw([9u8; 32]);
            let db = Database::create(
                FileBackend::new(dir.join(DATABASE_FILE)),
                &vault,
                void_crypto::argon2::Params::TEST_ONLY_WEAK,
            )
            .unwrap();
            let (identity, seeds) = Identity::generate_with_seeds().unwrap();
            let engine = Engine::new_persisted(
                identity,
                &seeds,
                Settings::default(),
                Box::new(MemoryTransport::new(Arc::clone(&relay), Arc::clone(&clock))),
                SecurityMode::InsecureForTesting,
                0,
                Box::new(db),
            )
            .unwrap();
            Box::into_raw(Box::new(VoidEngine::new(
                engine,
                Some(dir.join(ATTACHMENTS_DIR)),
            )))
        };
        let alice = persisted(&alice_dir);
        let bob = persisted(&bob_dir);

        unsafe {
            // Connect them, the short way void-client's own tests do.
            let (bundle, bob_queue) = (*bob).inner.lock().unwrap().create_bundle(b"r").unwrap();
            let bob_fp = (*alice)
                .inner
                .lock()
                .unwrap()
                .start_conversation(&bundle, "Bob", "hi", 1_000_000)
                .unwrap();
            let mut t_ms = 1_000_000_000u64;
            let tick = |engine: *mut VoidEngine, t: u64| {
                let mut outcome = VoidTickOutcome::Waiting;
                let mut msgs = VoidBytes::empty();
                assert_eq!(
                    void_engine_tick(engine, t, &mut outcome, &mut msgs),
                    VoidStatus::Ok
                );
                void_free_bytes(msgs);
                outcome
            };
            for _ in 0..40 {
                tick(alice, t_ms);
                t_ms += 5000;
            }
            let initial = {
                use void_relay::protocol::{Delivery, Frame, FrameType, Retrieve};
                let mut reassembler = void_proto::record::Reassembler::new(4);
                let mut payload = None;
                for _ in 0..64 {
                    let ch = relay
                        .handle(
                            &Frame::new(FrameType::Challenge, bob_queue.queue_id().to_vec()),
                            0,
                        )
                        .unwrap();
                    let mut challenge = [0u8; 32];
                    challenge.copy_from_slice(&ch.body);
                    let resp = relay
                        .handle(
                            &Frame::new(
                                FrameType::Retrieve,
                                Retrieve {
                                    queue_id: bob_queue.queue_id(),
                                    challenge,
                                    retrieval_public: bob_queue.retrieval_public(),
                                    proof: bob_queue.prove_retrieval(&challenge),
                                }
                                .encode(),
                            ),
                            0,
                        )
                        .unwrap();
                    let d = Delivery::decode(&resp.body).unwrap();
                    if d.sealed.is_empty() {
                        break;
                    }
                    let rec = void_proto::envelope::open(
                        &bob_queue.deposit_key(),
                        &void_proto::envelope::Deposit {
                            queue_id: bob_queue.queue_id(),
                            sealed: d.sealed,
                        },
                    )
                    .unwrap();
                    if let Ok(Some(p)) = reassembler.push(&rec) {
                        payload = Some(p);
                        break;
                    }
                }
                payload.unwrap()
            };
            let (alice_fp, _) = (*bob)
                .inner
                .lock()
                .unwrap()
                .accept_conversation(bundle.queue.queue_id, &initial, 1_000_000)
                .unwrap();

            // Alice seals and uploads a file of several windows' worth.
            let file: Vec<u8> = (0..300_000u32)
                .map(|i| (i.wrapping_mul(2654435761) >> 7) as u8)
                .collect();
            let source = file_to_send(&alice_dir.join("outbox"), "big.bin", &file);
            let mut sending: *mut VoidAttachment = std::ptr::null_mut();
            assert_eq!(
                void_engine_prepare_attachment(
                    alice,
                    source.as_ptr(),
                    b"big.bin".as_ptr(),
                    7,
                    b"application/octet-stream".as_ptr(),
                    24,
                    0,
                    0,
                    b"the data".as_ptr(),
                    8,
                    &mut sending,
                ),
                VoidStatus::Ok
            );
            let mut id = [0u8; 16];
            void_attachment_id(sending, id.as_mut_ptr());
            let mut up = relay_stream(&relay);
            assert_eq!(upload_attachment(&mut up, &*sending, 0), VoidStatus::Ok);
            let (mut done, mut total) = (0u32, 0u32);
            void_attachment_progress(sending, &mut done, &mut total);
            assert_eq!(done, total);
            assert!(
                total >= (*sending).attachment.data_chunks(),
                "padding went up too"
            );
            let mut message_id = 0u64;
            assert_eq!(
                void_engine_send_attachment(
                    alice,
                    bob_fp.as_ptr(),
                    sending,
                    t_ms / 1000,
                    &mut message_id
                ),
                VoidStatus::Ok
            );
            void_attachment_free(sending);

            // The sender's history shows it, and the sealed copy is local.
            let history = void_engine_messages(alice, bob_fp.as_ptr());
            let bytes = std::slice::from_raw_parts(history.data, history.len).to_vec();
            void_free_bytes(history);
            assert!(bytes.windows(16).any(|w| w == id));
            assert_eq!(bytes[bytes.len() - 2], 1, "alice holds her own sealed copy");

            // The pointer travels; Bob's history shows a file not yet here.
            for _ in 0..60 {
                tick(alice, t_ms);
                tick(bob, t_ms);
                t_ms += 5000;
            }
            let history = void_engine_messages(bob, alice_fp.as_ptr());
            let bytes = std::slice::from_raw_parts(history.data, history.len).to_vec();
            void_free_bytes(history);
            assert!(bytes.windows(16).any(|w| w == id), "bob has the pointer");
            assert_eq!(bytes[bytes.len() - 2], 0, "but not the file yet");
            let mut out = VoidBytes::empty();
            assert_eq!(
                void_engine_attachment_read(bob, id.as_ptr(), &mut out),
                VoidStatus::Failed
            );

            // Bob fetches it, every chunk checked, and the relay forgets it.
            let mut fetching: *mut VoidAttachment = std::ptr::null_mut();
            assert_eq!(
                void_engine_attachment_open(bob, id.as_ptr(), &mut fetching),
                VoidStatus::Ok
            );
            assert!((*fetching).incoming);
            let mut down = relay_stream(&relay);
            assert_eq!(download_attachment(&mut down, &*fetching), VoidStatus::Ok);
            void_attachment_free(fetching);
            assert_eq!(
                relay.metrics().unwrap().blobs,
                0,
                "deleted from the relay once fetched"
            );

            let mut out = VoidBytes::empty();
            assert_eq!(
                void_engine_attachment_read(bob, id.as_ptr(), &mut out),
                VoidStatus::Ok
            );
            assert_eq!(std::slice::from_raw_parts(out.data, out.len), &file[..]);
            void_free_bytes(out);

            let dest = bob_dir.join("exported.bin");
            let dest_c = std::ffi::CString::new(dest.to_str().unwrap()).unwrap();
            assert_eq!(
                void_engine_attachment_export(bob, id.as_ptr(), dest_c.as_ptr()),
                VoidStatus::Ok
            );
            assert_eq!(std::fs::read(&dest).unwrap(), file);

            // A tampered sealed copy is refused, never shown.
            let path = sealed_copy_path(&bob_dir.join(ATTACHMENTS_DIR), &id);
            let mut sealed = std::fs::read(&path).unwrap();
            sealed[5000] ^= 1;
            std::fs::write(&path, &sealed).unwrap();
            let mut out = VoidBytes::empty();
            assert_eq!(
                void_engine_attachment_read(bob, id.as_ptr(), &mut out),
                VoidStatus::Failed
            );

            void_engine_free(alice);
            void_engine_free(bob);
        }
        let _ = std::fs::remove_dir_all(&alice_dir);
        let _ = std::fs::remove_dir_all(&bob_dir);
    }

    #[test]
    fn an_invitations_status_and_link_cross_the_boundary() {
        let relay = b"relay.onion:9443";
        let mut engine: *mut VoidEngine = std::ptr::null_mut();
        unsafe {
            assert_eq!(void_engine_new(&mut engine), VoidStatus::Ok);
            let mut link = VoidBytes::empty();
            let mut id = [0u8; 16];
            assert_eq!(
                void_engine_create_invite(
                    engine,
                    relay.as_ptr(),
                    relay.len(),
                    b"Bob".as_ptr(),
                    3,
                    std::ptr::null(),
                    0,
                    1_000,
                    86_400,
                    &mut link,
                    id.as_mut_ptr(),
                ),
                VoidStatus::Ok
            );
            let made = std::slice::from_raw_parts(link.data, link.len).to_vec();
            void_free_bytes(link);
            // Nothing is parked yet: this engine has no transport, so every
            // record of the invitation is still waiting to go out.
            assert!(void_engine_invite_status(engine, id.as_ptr()) > 0);
            let shown = void_engine_invite_link(engine, id.as_ptr());
            assert_eq!(std::slice::from_raw_parts(shown.data, shown.len), &made[..]);
            void_free_bytes(shown);

            assert_eq!(
                void_engine_cancel_invite(engine, id.as_ptr()),
                VoidStatus::Ok
            );
            assert_eq!(void_engine_invite_status(engine, id.as_ptr()), -1);
            assert!(void_engine_invite_link(engine, id.as_ptr()).data.is_null());

            // The name on invitations is stored with the rest of the settings.
            let name = std::ffi::CString::new("Bob").unwrap();
            assert_eq!(
                void_engine_set_invite_name(engine, name.as_ptr()),
                VoidStatus::Ok
            );
            let got = void_engine_invite_name(engine);
            assert_eq!(std::slice::from_raw_parts(got.data, got.len), b"Bob");
            void_free_bytes(got);
            assert!(!void_engine_protection_acknowledged(engine));
            assert_eq!(void_engine_acknowledge_protection(engine), VoidStatus::Ok);
            assert!(void_engine_protection_acknowledged(engine));
            void_engine_free(engine);
        }
    }

    #[test]
    fn call_handles_survive_being_freed_mid_call_and_refuse_null() {
        unsafe {
            // Null handles produce errors, never crashes, on every call entry.
            let mut out = VoidBytes::empty();
            assert_eq!(
                void_call_media_recv(std::ptr::null_mut(), &mut out),
                VoidMediaRecv::Closed
            );
            assert_eq!(
                void_call_media_send(std::ptr::null_mut(), std::ptr::null(), 0),
                VoidStatus::BadArgument
            );
            void_call_media_close(std::ptr::null());
            void_call_media_free(std::ptr::null_mut());
            void_call_host_cancel(std::ptr::null());
            void_call_host_free(std::ptr::null_mut());
            let mut media: *mut VoidCallMedia = std::ptr::null_mut();
            assert_eq!(
                void_call_host_accept(
                    std::ptr::null_mut(),
                    [0u8; 32].as_ptr(),
                    [0u8; 16].as_ptr(),
                    false,
                    &mut media
                ),
                VoidStatus::BadArgument
            );
            assert_eq!(
                void_engine_mark_call_connected(std::ptr::null_mut(), [0u8; 32].as_ptr()),
                VoidStatus::BadArgument
            );
        }

        // The reference-counting contract, without a network: a handle freed
        // by one thread while another still holds a reference keeps the object
        // alive for the holder. `retain` is what every media entry point does
        // first.
        let host = std::sync::Arc::new(VoidCallHost {
            host: Mutex::new(None),
            address: String::from("x.onion"),
            cancelled: std::sync::atomic::AtomicBool::new(false),
        });
        let raw = std::sync::Arc::into_raw(host) as *mut VoidCallHost;
        unsafe {
            let held = retain(raw as *const VoidCallHost);
            void_call_host_cancel(raw);
            assert!(held.cancelled.load(std::sync::atomic::Ordering::SeqCst));
            void_call_host_free(raw);
            // Freed by the platform — still alive for the call in flight.
            assert_eq!(held.address, "x.onion");
            assert_eq!(std::sync::Arc::strong_count(&held), 1);
        }
    }

    #[test]
    fn a_call_handle_freed_while_many_threads_use_it_lives_until_the_last_one_is_done() {
        // What a call does to its handles: a sending thread, a receiving
        // thread, and the UI thread hanging up and freeing, all at once. Each
        // entry point takes its own reference first (`retain`), so the
        // platform's free must leave every in-flight use a live object, and the
        // object must be released exactly once, after the last of them.
        // Fewer under Miri, which checks every access and runs far slower.
        const THREADS: usize = if cfg!(miri) { 4 } else { 16 };
        const ROUNDS: usize = if cfg!(miri) { 10 } else { 2_000 };
        let host = std::sync::Arc::new(VoidCallHost {
            host: Mutex::new(None),
            address: String::from("x.onion"),
            cancelled: std::sync::atomic::AtomicBool::new(false),
        });
        let watch = std::sync::Arc::downgrade(&host);
        /// The handle as the platform holds it, carried to other threads the
        /// way a platform does — as a pointer, not an integer, so Miri can
        /// follow it.
        #[derive(Clone, Copy)]
        struct Handle(*const VoidCallHost);
        // Safety: the object behind it is shared by reference counting, which
        // is exactly what this test checks.
        unsafe impl Send for Handle {}
        let raw = Handle(std::sync::Arc::into_raw(host));
        let ready = std::sync::Arc::new(std::sync::Barrier::new(THREADS + 1));

        let workers: Vec<_> = (0..THREADS)
            .map(|_| {
                let ready = std::sync::Arc::clone(&ready);
                std::thread::spawn(move || {
                    let raw = raw;
                    // In flight before the platform frees: this is the
                    // reference the entry point it is inside of would hold.
                    let held = unsafe { retain(raw.0) };
                    ready.wait();
                    for _ in 0..ROUNDS {
                        let again = std::sync::Arc::clone(&held);
                        assert_eq!(again.address, "x.onion");
                        again
                            .cancelled
                            .store(true, std::sync::atomic::Ordering::SeqCst);
                        // An accept on a host whose service is already taken
                        // refuses, and never blocks.
                        assert!(again.host.lock().unwrap().is_none());
                    }
                })
            })
            .collect();

        ready.wait();
        // The UI thread hangs up while every worker is mid-call.
        unsafe { void_call_host_free(raw.0.cast_mut()) };
        assert!(
            watch.upgrade().is_some() || workers.iter().all(|w| w.is_finished()),
            "freed while in use"
        );
        for worker in workers {
            worker.join().unwrap();
        }
        assert!(
            watch.upgrade().is_none(),
            "released once the last user was done, and not leaked"
        );
    }

    #[test]
    fn call_events_encode_to_their_documented_layout() {
        use void_client::engine::CallEvent;
        let encoded = encode_call_events(&[
            CallEvent::Missed {
                contact_fingerprint: [7u8; 32],
                call_id: [9u8; 16],
            },
            CallEvent::Ended {
                contact_fingerprint: [1u8; 32],
                call_id: [2u8; 16],
                reason: void_proto::call::EndReason::Busy,
            },
        ]);
        // Every event without an address is exactly the fixed 57 bytes Swift
        // and Kotlin parse: kind, fingerprint, call id, reason, u32 address
        // length, u16 port, flags.
        assert_eq!(encoded.len(), 2 * 57);
        let (missed, ended) = encoded.split_at(57);
        assert_eq!(missed[0], 4);
        assert_eq!(&missed[1..33], &[7u8; 32]);
        assert_eq!(&missed[33..49], &[9u8; 16]);
        assert_eq!(missed[49], 0);
        assert_eq!(ended[0], 3);
        assert_eq!(ended[49], 5, "busy");
        assert_eq!(&ended[50..57], &[0u8; 7]);
    }

    #[test]
    fn a_video_call_says_so_in_its_events() {
        use void_client::engine::{ActiveCall, CallEvent};
        let call = ActiveCall {
            call_id: [3u8; 16],
            media_secret: [4u8; 32],
            role: void_proto::call::Role::Callee,
            peer: [5u8; 32],
            onion_address: String::from("abc.onion"),
            port: 9999,
            video: true,
            group: false,
            answered: false,
            started_at: 0,
        };
        let encoded = encode_call_events(&[CallEvent::Incoming(call)]);
        // kind, fingerprint, id, reason, address length, address, port, flags.
        assert_eq!(encoded.len(), 1 + 32 + 16 + 1 + 4 + 9 + 2 + 1);
        assert_eq!(encoded[0], 1);
        assert_eq!(*encoded.last().unwrap(), 1, "bit 0: video");
        assert!(
            !encoded.windows(32).any(|w| w == [4u8; 32]),
            "the media secret never rides an event"
        );
    }

    #[test]
    fn a_millisecond_timestamp_is_rejected_not_misread() {
        // The Android app passed milliseconds where seconds belong, and its
        // invitations expired 3.6 seconds after they were made. A value that
        // large is now refused at the boundary instead of misread.
        let now_ms = 1_759_000_000_000u64;
        let relay = b"relay.onion:9443";
        let mut engine: *mut VoidEngine = std::ptr::null_mut();
        unsafe {
            assert_eq!(void_engine_new(&mut engine), VoidStatus::Ok);
            let mut link = VoidBytes::empty();
            let mut id = [0u8; 16];
            assert_eq!(
                void_engine_create_invite(
                    engine,
                    relay.as_ptr(),
                    relay.len(),
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                    now_ms,
                    86_400,
                    &mut link,
                    id.as_mut_ptr(),
                ),
                VoidStatus::BadArgument
            );
            assert!(link.data.is_null());

            // The same instant in seconds is fine.
            assert_eq!(
                void_engine_create_invite(
                    engine,
                    relay.as_ptr(),
                    relay.len(),
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                    now_ms / 1000,
                    86_400,
                    &mut link,
                    id.as_mut_ptr(),
                ),
                VoidStatus::Ok
            );
            void_free_bytes(link);

            let fp = [0u8; 32];
            let text = std::ffi::CString::new("x").unwrap();
            let mut message_id = 0u64;
            assert_eq!(
                void_engine_send(engine, fp.as_ptr(), text.as_ptr(), now_ms, &mut message_id),
                VoidStatus::BadArgument
            );
            void_engine_free(engine);
        }
    }

    #[test]
    fn fingerprint_rendering_roundtrips_across_the_boundary() {
        let mut engine: *mut VoidEngine = std::ptr::null_mut();
        unsafe {
            assert_eq!(void_engine_new(&mut engine), VoidStatus::Ok);
            let words = void_fingerprint_words(engine);
            assert!(words.len > 0);
            let text = std::slice::from_raw_parts(words.data, words.len);
            let fp = (*engine).inner.lock().unwrap().fingerprint();

            assert_eq!(
                void_fingerprint_matches(fp.as_ptr(), 32, text.as_ptr(), text.len()),
                1
            );
            let wrong = b"lusab-babad-gutih-tugad";
            assert_eq!(
                void_fingerprint_matches(fp.as_ptr(), 32, wrong.as_ptr(), wrong.len()),
                0
            );

            void_free_bytes(words);
            void_engine_free(engine);
        }
    }

    #[test]
    fn required_text_crosses_the_boundary_intact() {
        // The reason these are exported at all: the wording must not drift
        // between Swift and Kotlin.
        unsafe {
            let cases: [(extern "C" fn() -> VoidBytes, &str); 3] = [
                (
                    void_text_duress_disclosure,
                    "does not give you something to show instead",
                ),
                (void_text_device_loss_warning, "permanently"),
                (void_text_export_storage_warning, "iCloud"),
            ];
            for (get, needle) in cases {
                let b = get();
                let s = std::str::from_utf8(std::slice::from_raw_parts(b.data, b.len)).unwrap();
                assert!(s.contains(needle), "missing {needle} in {s}");
                void_free_bytes(b);
            }
        }
    }

    #[test]
    fn vault_backing_descriptions_are_honest() {
        unsafe {
            let b = void_vault_backing_description(VoidVaultBacking::Tee);
            let s = std::str::from_utf8(std::slice::from_raw_parts(b.data, b.len)).unwrap();
            assert!(
                s.contains("weaker"),
                "the TEE fallback must be described as weaker"
            );
            void_free_bytes(b);
        }
    }

    #[test]
    fn constants_match_the_core() {
        assert_eq!(void_protocol_version(), void_proto::PROTOCOL_VERSION);
        assert_eq!(void_record_size(), void_proto::record::RECORD_SIZE);
    }

    #[test]
    fn freeing_an_empty_buffer_is_safe() {
        unsafe {
            void_free_bytes(VoidBytes::empty());
        }
    }
}
