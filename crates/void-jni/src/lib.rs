//! # void-jni
//!
//! The JNI ABI the Kotlin client calls, mirroring `void-ffi`'s C ABI rather
//! than reimplementing it: every function here does JNI type conversion
//! (`jbyteArray`/`jstring`/`jlong` in, Kotlin objects out) and then calls
//! straight into a `void_ffi::void_*` function. The engine logic, error
//! mapping, and the `catch_unwind` discipline all already live at that layer
//! (see `void-ffi`'s module docs) — duplicating it here for JNI's sake would
//! be a second copy of the one thing NFR-SEC-02 asks to keep small and
//! reviewable.
//!
//! ## Why a second unsafe crate instead of extending void-ffi
//!
//! `void-ffi` is unsafe in exactly one shape: a caller pointer and a length.
//! JNI's unsafety is a different shape — `JNIEnv`, `jobject`, exceptions —
//! and mixing the two ABIs in one file would make neither boundary the "one
//! shape" NFR-SEC-02 asks for. `void-jni` depends on `void-ffi` as an
//! ordinary Rust library and never touches a `VoidEngine`'s fields directly;
//! it only ever holds the opaque pointers `void-ffi` hands back. See
//! `docs/DECISIONS.md`'s entry on this split.
//!
//! ## The rules this boundary follows
//!
//! Same three as void-ffi's: no panic crosses into the JVM (every entry
//! point is wrapped in `catch_unwind`), no secret is ever returned as a JVM
//! object title or log-visible value, and null/empty inputs produce a
//! sentinel result (0, an empty array, a null object) rather than a crash.

#![allow(clippy::missing_safety_doc)]

use std::panic::{catch_unwind, AssertUnwindSafe};

use jni::objects::{JByteArray, JClass, JIntArray, JObject, JString, JValue};
use jni::sys::{jboolean, jbyteArray, jint, jlong, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;

use void_ffi::{
    VoidBytes, VoidEngine, VoidPinOutcome, VoidPinVerifier, VoidStatus, VoidTickOutcome,
    VoidTorHandle, VoidVaultBacking,
};

// --- small conversion helpers ------------------------------------------------

fn empty_bytes() -> VoidBytes {
    VoidBytes {
        data: std::ptr::null_mut(),
        len: 0,
    }
}

fn read_bytes(env: &mut JNIEnv, arr: &JByteArray) -> Vec<u8> {
    env.convert_byte_array(arr).unwrap_or_default()
}

fn read_string(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s)
        .map(|j| j.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn new_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s)
        .map(|j| j.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

/// Converts and frees a `VoidBytes` the platform must treat as UTF-8 text.
unsafe fn bytes_to_jstring(env: &mut JNIEnv, bytes: VoidBytes) -> jstring {
    let text = if bytes.data.is_null() || bytes.len == 0 {
        String::new()
    } else {
        let slice = std::slice::from_raw_parts(bytes.data, bytes.len);
        String::from_utf8_lossy(slice).into_owned()
    };
    void_ffi::void_free_bytes(bytes);
    new_jstring(env, &text)
}

/// Converts and frees a `VoidBytes` the platform must treat as an opaque
/// buffer (a fingerprint, an encoded contact list, a wire record).
unsafe fn bytes_to_jbytearray(env: &mut JNIEnv, bytes: VoidBytes) -> jbyteArray {
    let slice: &[u8] = if bytes.data.is_null() || bytes.len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(bytes.data, bytes.len)
    };
    let out = env
        .byte_array_from_slice(slice)
        .map(|a| a.into_raw())
        .unwrap_or(std::ptr::null_mut());
    void_ffi::void_free_bytes(bytes);
    out
}

/// Runs `f`, converting any panic into `default`. Deliberately takes no
/// `JNIEnv` of its own — callers close over a `&mut JNIEnv` they already
/// hold, so this stays a plain `FnOnce() -> R` with no lifetime to thread
/// through, unlike an earlier version of this file that tried to pass `env`
/// through `guard` itself and fought the borrow checker for it.
fn guard<R>(default: R, f: impl FnOnce() -> R) -> R {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(default)
}

fn find_and_new_object<'a>(
    env: &mut JNIEnv<'a>,
    class_name: &str,
    sig: &str,
    args: &[JValue],
) -> JObject<'a> {
    match env.find_class(class_name) {
        Ok(class) => env
            .new_object(class, sig, args)
            .unwrap_or_else(|_| JObject::null()),
        Err(_) => JObject::null(),
    }
}

// --- lifecycle ----------------------------------------------------------------

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_engineNew(_env: JNIEnv, _class: JClass) -> jlong {
    guard(0, || unsafe {
        let mut out: *mut VoidEngine = std::ptr::null_mut();
        if void_ffi::void_engine_new(&mut out) == VoidStatus::Ok {
            out as jlong
        } else {
            0
        }
    })
}

/// Opens this device's engine — restoring it, or creating it on first launch.
/// Returns the handle, or 0 on failure; `outStatus[0]` receives the
/// `VoidStatus` so Kotlin can tell `LOCKED` (wrong or destroyed key) from any
/// other failure. See `void_ffi::void_engine_open`.
///
/// The KEK is copied out of the JVM array and zeroized on this side after the
/// call; the Kotlin caller zeroizes its own array too (`ByteArray.fill(0)`).
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_engineOpen(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    kek: JByteArray,
    backing: jint,
    now_ms: jlong,
    out_status: JIntArray,
) -> jlong {
    let env = &mut env;
    guard(0, || {
        let dir = read_string(env, &data_dir);
        let mut key = read_bytes(env, &kek);
        let status = if key.len() != 32 {
            (VoidStatus::BadArgument, 0)
        } else if let Ok(dir_c) = std::ffi::CString::new(dir) {
            let backing = match backing {
                0 => VoidVaultBacking::SecureEnclave,
                1 => VoidVaultBacking::StrongBox,
                2 => VoidVaultBacking::Tee,
                _ => VoidVaultBacking::Software,
            };
            let mut out: *mut VoidEngine = std::ptr::null_mut();
            let status = unsafe {
                void_ffi::void_engine_open(
                    dir_c.as_ptr(),
                    key.as_ptr(),
                    backing,
                    now_ms as u64,
                    &mut out,
                )
            };
            (
                status,
                if status == VoidStatus::Ok {
                    out as jlong
                } else {
                    0
                },
            )
        } else {
            (VoidStatus::BadArgument, 0)
        };
        for b in key.iter_mut() {
            *b = 0;
        }
        std::hint::black_box(&key);
        let _ = env.set_int_array_region(&out_status, 0, &[status.0 as jint]);
        status.1
    })
}

/// The stored history with one contact. Layout is documented on
/// `void_ffi::void_engine_messages`.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_messages(
    mut env: JNIEnv,
    _class: JClass,
    engine_handle: jlong,
    fingerprint: JByteArray,
) -> jbyteArray {
    let env = &mut env;
    guard(std::ptr::null_mut(), || {
        let fp = read_bytes(env, &fingerprint);
        if engine_handle == 0 || fp.len() != 32 {
            return unsafe { bytes_to_jbytearray(env, empty_bytes()) };
        }
        unsafe {
            bytes_to_jbytearray(
                env,
                void_ffi::void_engine_messages(engine_handle as *const VoidEngine, fp.as_ptr()),
            )
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_engineFree(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    guard((), || unsafe {
        void_ffi::void_engine_free(handle as *mut VoidEngine);
    })
}

// --- identity -------------------------------------------------------------

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_fingerprintWords(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let env = &mut env;
    guard(std::ptr::null_mut(), || unsafe {
        let bytes = void_ffi::void_fingerprint_words(handle as *const VoidEngine);
        bytes_to_jstring(env, bytes)
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_fingerprintNumbers(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let env = &mut env;
    guard(std::ptr::null_mut(), || unsafe {
        let bytes = void_ffi::void_fingerprint_numbers(handle as *const VoidEngine);
        bytes_to_jstring(env, bytes)
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_fingerprintRenderWords(
    mut env: JNIEnv,
    _class: JClass,
    fingerprint: JByteArray,
) -> jstring {
    let env = &mut env;
    guard(std::ptr::null_mut(), || {
        let fp = read_bytes(env, &fingerprint);
        if fp.len() != 32 {
            return std::ptr::null_mut();
        }
        unsafe {
            let bytes = void_ffi::void_fingerprint_render_words(fp.as_ptr());
            bytes_to_jstring(env, bytes)
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_fingerprintMatches(
    mut env: JNIEnv,
    _class: JClass,
    expected: JByteArray,
    input: JString,
) -> jboolean {
    let env = &mut env;
    guard(JNI_FALSE, || {
        let expected = read_bytes(env, &expected);
        let input = read_string(env, &input);
        let result = unsafe {
            void_ffi::void_fingerprint_matches(
                expected.as_ptr(),
                expected.len(),
                input.as_ptr(),
                input.len(),
            )
        };
        if result == 1 {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    })
}

// --- required user-facing text ---------------------------------------------

macro_rules! text_getter {
    ($jni_name:ident, $ffi_fn:path) => {
        #[no_mangle]
        pub extern "system" fn $jni_name(mut env: JNIEnv, _class: JClass) -> jstring {
            let env = &mut env;
            guard(std::ptr::null_mut(), || unsafe {
                bytes_to_jstring(env, $ffi_fn())
            })
        }
    };
}

text_getter!(
    Java_app_void_VoidCore_textDuressDisclosure,
    void_ffi::void_text_duress_disclosure
);
text_getter!(
    Java_app_void_VoidCore_textDuressConfirmation,
    void_ffi::void_text_duress_confirmation
);
text_getter!(
    Java_app_void_VoidCore_textDeviceLossWarning,
    void_ffi::void_text_device_loss_warning
);
text_getter!(
    Java_app_void_VoidCore_textCallDisclosure,
    void_ffi::void_call_disclosure
);
text_getter!(
    Java_app_void_VoidCore_textExportStorageWarning,
    void_ffi::void_text_export_storage_warning
);

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_vaultBackingDescription(
    mut env: JNIEnv,
    _class: JClass,
    backing: jint,
) -> jstring {
    let env = &mut env;
    guard(std::ptr::null_mut(), || {
        let backing = match backing {
            0 => VoidVaultBacking::SecureEnclave,
            1 => VoidVaultBacking::StrongBox,
            2 => VoidVaultBacking::Tee,
            _ => VoidVaultBacking::Software,
        };
        unsafe { bytes_to_jstring(env, void_ffi::void_vault_backing_description(backing)) }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_protocolId(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let env = &mut env;
    guard(std::ptr::null_mut(), || unsafe {
        let cstr = std::ffi::CStr::from_ptr(void_ffi::void_protocol_id());
        new_jstring(env, &cstr.to_string_lossy())
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_recordSize(_env: JNIEnv, _class: JClass) -> jint {
    void_ffi::void_record_size() as jint
}

// --- duress and the lock screen ---------------------------------------------

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_pinVerifierNew(
    mut env: JNIEnv,
    _class: JClass,
    unlock_pin: JByteArray,
    duress_pin: JByteArray,
    salt: JByteArray,
) -> jlong {
    let env = &mut env;
    guard(0, || {
        let unlock = read_bytes(env, &unlock_pin);
        let duress = read_bytes(env, &duress_pin);
        let salt = read_bytes(env, &salt);
        unsafe {
            let mut out: *mut VoidPinVerifier = std::ptr::null_mut();
            let (duress_ptr, duress_len) = if duress.is_empty() {
                (std::ptr::null(), 0)
            } else {
                (duress.as_ptr(), duress.len())
            };
            let status = void_ffi::void_pin_verifier_new(
                unlock.as_ptr(),
                unlock.len(),
                duress_ptr,
                duress_len,
                salt.as_ptr(),
                salt.len(),
                &mut out,
            );
            if status == VoidStatus::Ok {
                out as jlong
            } else {
                0
            }
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_pinVerifierFree(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    guard((), || unsafe {
        void_ffi::void_pin_verifier_free(handle as *mut VoidPinVerifier);
    })
}

/// Matches `void_ffi::VoidPinOutcome`'s discriminants: 0 unlock, 1 duress, 2
/// wrong, 3 error. Kotlin's `PinOutcome` enum (added alongside this) mirrors
/// them the same way `VoidTickOutcome`/`TickResult` do.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_pinCheck(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    pin: JByteArray,
) -> jint {
    let env = &mut env;
    guard(VoidPinOutcome::Error as jint, || {
        let pin = read_bytes(env, &pin);
        let outcome = unsafe {
            void_ffi::void_pin_check(handle as *const VoidPinVerifier, pin.as_ptr(), pin.len())
        };
        outcome as jint
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_engineDuressDestroy(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jboolean {
    guard(JNI_FALSE, || unsafe {
        if void_ffi::void_engine_duress_destroy(handle as *mut VoidEngine) == VoidStatus::Ok {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    })
}

// --- Tor ---------------------------------------------------------------------

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_torBootstrap(
    mut env: JNIEnv,
    _class: JClass,
    state_dir: JString,
    cache_dir: JString,
) -> jlong {
    let env = &mut env;
    guard(0, || {
        let state_dir = read_string(env, &state_dir);
        let cache_dir = read_string(env, &cache_dir);
        let (Ok(state_c), Ok(cache_c)) = (
            std::ffi::CString::new(state_dir),
            std::ffi::CString::new(cache_dir),
        ) else {
            return 0;
        };
        unsafe {
            let mut out: *mut VoidTorHandle = std::ptr::null_mut();
            let status = void_ffi::void_tor_bootstrap(state_c.as_ptr(), cache_c.as_ptr(), &mut out);
            if status == VoidStatus::Ok {
                out as jlong
            } else {
                0
            }
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_torFree(_env: JNIEnv, _class: JClass, handle: jlong) {
    guard((), || unsafe {
        void_ffi::void_tor_free(handle as *mut VoidTorHandle);
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_engineAttachTor(
    mut env: JNIEnv,
    _class: JClass,
    engine_handle: jlong,
    tor_handle: jlong,
    onion_address: JString,
    port: jint,
) -> jint {
    let env = &mut env;
    guard(VoidStatus::Internal as jint, || {
        let onion_address = read_string(env, &onion_address);
        let Ok(onion_c) = std::ffi::CString::new(onion_address) else {
            return VoidStatus::BadArgument as jint;
        };
        unsafe {
            void_ffi::void_engine_attach_tor(
                engine_handle as *mut VoidEngine,
                tor_handle as *const VoidTorHandle,
                onion_c.as_ptr(),
                port as u16,
            ) as jint
        }
    })
}

// --- conversations -------------------------------------------------------

/// `app.void.NativeInviteResult(link: String, inviteId: ByteArray)`.
///
/// `now` and `ttlSeconds` are in seconds. A millisecond value is refused by
/// void-ffi rather than misread — see `void_ffi`'s `MAX_PLAUSIBLE_UNIX_SECONDS`.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_app_void_VoidCore_createInvite<'a>(
    mut env: JNIEnv<'a>,
    _class: JClass<'a>,
    engine_handle: jlong,
    relay_hint: JByteArray<'a>,
    my_label: JString<'a>,
    contact_label: JString<'a>,
    now: jlong,
    ttl_seconds: jlong,
) -> JObject<'a> {
    let env = &mut env;
    guard(JObject::null(), || {
        let hint = read_bytes(env, &relay_hint);
        let my_label = read_string(env, &my_label);
        let contact_label = read_string(env, &contact_label);
        unsafe {
            let mut out_link = empty_bytes();
            let mut out_id = [0u8; 16];
            let status = void_ffi::void_engine_create_invite(
                engine_handle as *mut VoidEngine,
                hint.as_ptr(),
                hint.len(),
                my_label.as_ptr(),
                my_label.len(),
                contact_label.as_ptr(),
                contact_label.len(),
                now as u64,
                ttl_seconds as u64,
                &mut out_link,
                out_id.as_mut_ptr(),
            );
            if status != VoidStatus::Ok {
                return JObject::null();
            }
            let link_jstring = bytes_to_jstring(env, out_link);
            let link_jobject = JObject::from_raw(link_jstring);
            let id_raw = env
                .byte_array_from_slice(&out_id)
                .map(|a| a.into_raw())
                .unwrap_or(std::ptr::null_mut());
            let id_jobject = JObject::from_raw(id_raw);
            find_and_new_object(
                env,
                "app/void/NativeInviteResult",
                "(Ljava/lang/String;[B)V",
                &[JValue::Object(&link_jobject), JValue::Object(&id_jobject)],
            )
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_cancelInvite(
    mut env: JNIEnv,
    _class: JClass,
    engine_handle: jlong,
    invite_id: JByteArray,
) -> jboolean {
    let env = &mut env;
    guard(JNI_FALSE, || {
        let id = read_bytes(env, &invite_id);
        if engine_handle == 0 || id.len() != 16 {
            return JNI_FALSE;
        }
        unsafe {
            if void_ffi::void_engine_cancel_invite(engine_handle as *mut VoidEngine, id.as_ptr())
                == VoidStatus::Ok
            {
                JNI_TRUE
            } else {
                JNI_FALSE
            }
        }
    })
}

/// Drains contact events. Layout is documented on
/// `void_ffi::void_engine_take_contact_events`; Kotlin parses it in
/// `ContactEvent.parseAll`.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_takeContactEvents(
    mut env: JNIEnv,
    _class: JClass,
    engine_handle: jlong,
) -> jbyteArray {
    let env = &mut env;
    guard(std::ptr::null_mut(), || unsafe {
        if engine_handle == 0 {
            return bytes_to_jbytearray(env, empty_bytes());
        }
        bytes_to_jbytearray(
            env,
            void_ffi::void_engine_take_contact_events(engine_handle as *mut VoidEngine),
        )
    })
}

/// `app.void.NativeOpenResult(status: Int, fetchId: ByteArray)`.
///
/// `fetchId` is empty unless `status` is `VoidStatus::Ok`. See
/// `void_ffi::void_engine_open_invite`.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_openInvite<'a>(
    mut env: JNIEnv<'a>,
    _class: JClass<'a>,
    engine_handle: jlong,
    link: JString<'a>,
    now: jlong,
) -> JObject<'a> {
    let env = &mut env;
    guard(JObject::null(), || {
        let link = read_string(env, &link);
        let Ok(link_c) = std::ffi::CString::new(link) else {
            return status_with_bytes(
                env,
                "app/void/NativeOpenResult",
                VoidStatus::BadArgument,
                &[],
            );
        };
        let mut out_id = [0u8; 16];
        let status = unsafe {
            void_ffi::void_engine_open_invite(
                engine_handle as *mut VoidEngine,
                link_c.as_ptr(),
                now as u64,
                out_id.as_mut_ptr(),
            )
        };
        let id: &[u8] = if status == VoidStatus::Ok {
            &out_id
        } else {
            &[]
        };
        status_with_bytes(env, "app/void/NativeOpenResult", status, id)
    })
}

/// `app.void.NativeStartResult(status: Int, fingerprint: ByteArray)`.
///
/// The status is passed through rather than collapsed to null, so Kotlin can
/// say the invitation expired, or that they are already connected, instead of
/// "something went wrong". See `void_ffi::void_engine_confirm_invite`.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_confirmInvite<'a>(
    mut env: JNIEnv<'a>,
    _class: JClass<'a>,
    engine_handle: jlong,
    fetch_id: JByteArray<'a>,
    local_name: JString<'a>,
    first_message: JString<'a>,
    now: jlong,
) -> JObject<'a> {
    let env = &mut env;
    guard(JObject::null(), || {
        let id = read_bytes(env, &fetch_id);
        let local_name = read_string(env, &local_name);
        let first_message = read_string(env, &first_message);
        let (Ok(name_c), Ok(msg_c)) = (
            std::ffi::CString::new(local_name),
            std::ffi::CString::new(first_message),
        ) else {
            return status_with_bytes(
                env,
                "app/void/NativeStartResult",
                VoidStatus::BadArgument,
                &[],
            );
        };
        if id.len() != 16 {
            return status_with_bytes(
                env,
                "app/void/NativeStartResult",
                VoidStatus::BadArgument,
                &[],
            );
        }
        let mut out_fp = [0u8; 32];
        let status = unsafe {
            void_ffi::void_engine_confirm_invite(
                engine_handle as *mut VoidEngine,
                id.as_ptr(),
                name_c.as_ptr(),
                msg_c.as_ptr(),
                now as u64,
                out_fp.as_mut_ptr(),
            )
        };
        let fingerprint: &[u8] = if status == VoidStatus::Ok {
            &out_fp
        } else {
            &[]
        };
        status_with_bytes(env, "app/void/NativeStartResult", status, fingerprint)
    })
}

/// Builds one of the `(status: Int, bytes: ByteArray)` result classes.
fn status_with_bytes<'a>(
    env: &mut JNIEnv<'a>,
    class: &str,
    status: VoidStatus,
    bytes: &[u8],
) -> JObject<'a> {
    let raw = env
        .byte_array_from_slice(bytes)
        .map(|a| a.into_raw())
        .unwrap_or(std::ptr::null_mut());
    // Safety: `raw` is either null or a local reference just created above.
    let array = unsafe { JObject::from_raw(raw) };
    find_and_new_object(
        env,
        class,
        "(I[B)V",
        &[JValue::Int(status as jint), JValue::Object(&array)],
    )
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_cancelFetch(
    mut env: JNIEnv,
    _class: JClass,
    engine_handle: jlong,
    fetch_id: JByteArray,
) -> jboolean {
    let env = &mut env;
    guard(JNI_FALSE, || {
        let id = read_bytes(env, &fetch_id);
        if engine_handle == 0 || id.len() != 16 {
            return JNI_FALSE;
        }
        let status = unsafe {
            void_ffi::void_engine_cancel_fetch(engine_handle as *mut VoidEngine, id.as_ptr())
        };
        if status == VoidStatus::Ok {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    })
}

/// Records still to upload for one of our invitations, or -1 once it is no
/// longer outstanding. See `void_ffi::void_engine_invite_status`.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_inviteStatus(
    mut env: JNIEnv,
    _class: JClass,
    engine_handle: jlong,
    invite_id: JByteArray,
) -> jint {
    let env = &mut env;
    guard(-1, || {
        let id = read_bytes(env, &invite_id);
        if engine_handle == 0 || id.len() != 16 {
            return -1;
        }
        unsafe {
            void_ffi::void_engine_invite_status(engine_handle as *const VoidEngine, id.as_ptr())
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_inviteLink(
    mut env: JNIEnv,
    _class: JClass,
    engine_handle: jlong,
    invite_id: JByteArray,
) -> jstring {
    let env = &mut env;
    guard(std::ptr::null_mut(), || {
        let id = read_bytes(env, &invite_id);
        if engine_handle == 0 || id.len() != 16 {
            return new_jstring(env, "");
        }
        unsafe {
            let bytes =
                void_ffi::void_engine_invite_link(engine_handle as *const VoidEngine, id.as_ptr());
            bytes_to_jstring(env, bytes)
        }
    })
}

/// Returns the `VoidStatus` ordinal.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_renameContact(
    mut env: JNIEnv,
    _class: JClass,
    engine_handle: jlong,
    fingerprint: JByteArray,
    name: JString,
) -> jint {
    let env = &mut env;
    guard(VoidStatus::Internal as jint, || {
        let fp = read_bytes(env, &fingerprint);
        let name = read_string(env, &name);
        if engine_handle == 0 || fp.len() != 32 {
            return VoidStatus::BadArgument as jint;
        }
        let Ok(name_c) = std::ffi::CString::new(name) else {
            return VoidStatus::BadArgument as jint;
        };
        unsafe {
            void_ffi::void_engine_rename_contact(
                engine_handle as *mut VoidEngine,
                fp.as_ptr(),
                name_c.as_ptr(),
            ) as jint
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_inviteName(
    mut env: JNIEnv,
    _class: JClass,
    engine_handle: jlong,
) -> jstring {
    let env = &mut env;
    guard(std::ptr::null_mut(), || unsafe {
        if engine_handle == 0 {
            return new_jstring(env, "");
        }
        bytes_to_jstring(
            env,
            void_ffi::void_engine_invite_name(engine_handle as *const VoidEngine),
        )
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_setInviteName(
    mut env: JNIEnv,
    _class: JClass,
    engine_handle: jlong,
    name: JString,
) -> jboolean {
    let env = &mut env;
    guard(JNI_FALSE, || {
        let name = read_string(env, &name);
        let Ok(name_c) = std::ffi::CString::new(name) else {
            return JNI_FALSE;
        };
        if engine_handle == 0 {
            return JNI_FALSE;
        }
        let status = unsafe {
            void_ffi::void_engine_set_invite_name(engine_handle as *mut VoidEngine, name_c.as_ptr())
        };
        if status == VoidStatus::Ok {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_protectionAcknowledged(
    _env: JNIEnv,
    _class: JClass,
    engine_handle: jlong,
) -> jboolean {
    guard(JNI_FALSE, || unsafe {
        if engine_handle != 0
            && void_ffi::void_engine_protection_acknowledged(engine_handle as *const VoidEngine)
        {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_acknowledgeProtection(
    _env: JNIEnv,
    _class: JClass,
    engine_handle: jlong,
) -> jboolean {
    guard(JNI_FALSE, || unsafe {
        if engine_handle != 0
            && void_ffi::void_engine_acknowledge_protection(engine_handle as *mut VoidEngine)
                == VoidStatus::Ok
        {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    })
}

/// `app.void.NativeSendResult(status: Int, messageId: Long)`.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_send<'a>(
    mut env: JNIEnv<'a>,
    _class: JClass<'a>,
    engine_handle: jlong,
    fingerprint: JByteArray<'a>,
    text: JString<'a>,
    now: jlong,
) -> JObject<'a> {
    let env = &mut env;
    guard(JObject::null(), || {
        let fp = read_bytes(env, &fingerprint);
        let text = read_string(env, &text);
        if fp.len() != 32 {
            return find_and_new_object(
                env,
                "app/void/NativeSendResult",
                "(IJ)V",
                &[
                    JValue::Int(VoidStatus::BadArgument as jint),
                    JValue::Long(0),
                ],
            );
        }
        let Ok(text_c) = std::ffi::CString::new(text) else {
            return find_and_new_object(
                env,
                "app/void/NativeSendResult",
                "(IJ)V",
                &[
                    JValue::Int(VoidStatus::BadArgument as jint),
                    JValue::Long(0),
                ],
            );
        };
        let mut out_id: u64 = 0;
        let status = unsafe {
            void_ffi::void_engine_send(
                engine_handle as *mut VoidEngine,
                fp.as_ptr(),
                text_c.as_ptr(),
                now as u64,
                &mut out_id,
            )
        };
        find_and_new_object(
            env,
            "app/void/NativeSendResult",
            "(IJ)V",
            &[JValue::Int(status as jint), JValue::Long(out_id as jlong)],
        )
    })
}

/// `app.void.NativeTickResult(outcome: Int, messages: ByteArray)`.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_tick<'a>(
    mut env: JNIEnv<'a>,
    _class: JClass<'a>,
    engine_handle: jlong,
    now_ms: jlong,
) -> JObject<'a> {
    let env = &mut env;
    guard(JObject::null(), || unsafe {
        let mut outcome = VoidTickOutcome::Waiting;
        let mut messages = empty_bytes();
        void_ffi::void_engine_tick(
            engine_handle as *mut VoidEngine,
            now_ms as u64,
            &mut outcome,
            &mut messages,
        );
        let msgs_raw = bytes_to_jbytearray(env, messages);
        let msgs_jobject = JObject::from_raw(msgs_raw);
        find_and_new_object(
            env,
            "app/void/NativeTickResult",
            "(I[B)V",
            &[JValue::Int(outcome as jint), JValue::Object(&msgs_jobject)],
        )
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_contacts(
    mut env: JNIEnv,
    _class: JClass,
    engine_handle: jlong,
) -> jbyteArray {
    let env = &mut env;
    guard(std::ptr::null_mut(), || unsafe {
        let bytes = void_ffi::void_engine_contacts(engine_handle as *const VoidEngine);
        bytes_to_jbytearray(env, bytes)
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_markVerified(
    mut env: JNIEnv,
    _class: JClass,
    engine_handle: jlong,
    fingerprint: JByteArray,
) -> jboolean {
    let env = &mut env;
    guard(JNI_FALSE, || {
        let fp = read_bytes(env, &fingerprint);
        if fp.len() != 32 {
            return JNI_FALSE;
        }
        unsafe {
            if void_ffi::void_engine_mark_verified(engine_handle as *mut VoidEngine, fp.as_ptr())
                == VoidStatus::Ok
            {
                JNI_TRUE
            } else {
                JNI_FALSE
            }
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_acknowledgeKeyChange(
    mut env: JNIEnv,
    _class: JClass,
    engine_handle: jlong,
    fingerprint: JByteArray,
) -> jboolean {
    let env = &mut env;
    guard(JNI_FALSE, || {
        let fp = read_bytes(env, &fingerprint);
        if fp.len() != 32 {
            return JNI_FALSE;
        }
        unsafe {
            if void_ffi::void_engine_acknowledge_key_change(
                engine_handle as *mut VoidEngine,
                fp.as_ptr(),
            ) == VoidStatus::Ok
            {
                JNI_TRUE
            } else {
                JNI_FALSE
            }
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_revokeContact(
    mut env: JNIEnv,
    _class: JClass,
    engine_handle: jlong,
    fingerprint: JByteArray,
) -> jboolean {
    let env = &mut env;
    guard(JNI_FALSE, || {
        let fp = read_bytes(env, &fingerprint);
        if fp.len() != 32 {
            return JNI_FALSE;
        }
        unsafe {
            if void_ffi::void_engine_revoke_contact(engine_handle as *mut VoidEngine, fp.as_ptr())
                == VoidStatus::Ok
            {
                JNI_TRUE
            } else {
                JNI_FALSE
            }
        }
    })
}

// --- calls --------------------------------------------------------------------
//
// Mirrors void-ffi's call surface one-for-one. The two halves stay separate
// here for the same reason they are separate there: signalling goes through
// the engine, media goes through a direct onion connection, and the only
// thing crossing this boundary for media is opaque encoded audio.
//
// Media keys never become JVM objects. `answerCall` writes the secret into a
// byte array the Kotlin side passes straight back into `mediaConnect` and
// otherwise never reads — a JVM byte array cannot be zeroized on demand, so
// the less time key material spends in one, the better.

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callHostPublish(
    mut env: JNIEnv,
    _class: JClass,
    tor: jlong,
    key_dir: JString,
) -> jlong {
    let env = &mut env;
    guard(0, || {
        if tor == 0 {
            return 0;
        }
        let key_dir = read_string(env, &key_dir);
        let Ok(key_c) = std::ffi::CString::new(key_dir) else {
            return 0;
        };
        unsafe {
            let mut out: *mut void_ffi::VoidCallHost = std::ptr::null_mut();
            if void_ffi::void_call_host_publish(
                tor as *const VoidTorHandle,
                key_c.as_ptr(),
                &mut out,
            ) == VoidStatus::Ok
            {
                out as jlong
            } else {
                0
            }
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callHostAddress(
    mut env: JNIEnv,
    _class: JClass,
    host: jlong,
) -> jstring {
    let env = &mut env;
    guard(std::ptr::null_mut(), || unsafe {
        if host == 0 {
            return new_jstring(env, "");
        }
        bytes_to_jstring(
            env,
            void_ffi::void_call_host_address(host as *const void_ffi::VoidCallHost),
        )
    })
}

/// Blocks until the callee connects, the answer window closes, or
/// `callHostCancel`. Kotlin must call this off the main thread, straight after
/// placing the call.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callHostAccept(
    mut env: JNIEnv,
    _class: JClass,
    host: jlong,
    media_secret: JByteArray,
    call_id: JByteArray,
    video: jboolean,
) -> jlong {
    let env = &mut env;
    guard(0, || {
        let secret = read_bytes(env, &media_secret);
        let id = read_bytes(env, &call_id);
        if host == 0 || secret.len() != 32 || id.len() != 16 {
            return 0;
        }
        unsafe {
            let mut out: *mut void_ffi::VoidCallMedia = std::ptr::null_mut();
            if void_ffi::void_call_host_accept(
                host as *mut void_ffi::VoidCallHost,
                secret.as_ptr(),
                id.as_ptr(),
                video != JNI_FALSE,
                &mut out,
            ) == VoidStatus::Ok
            {
                out as jlong
            } else {
                0
            }
        }
    })
}

/// Wakes a blocked `callHostAccept` (it returns 0). The caller hung up while it
/// rang.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callHostCancel(
    _env: JNIEnv,
    _class: JClass,
    host: jlong,
) {
    guard((), || unsafe {
        if host != 0 {
            void_ffi::void_call_host_cancel(host as *const void_ffi::VoidCallHost);
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callHostFree(
    _env: JNIEnv,
    _class: JClass,
    host: jlong,
) {
    guard((), || unsafe {
        if host != 0 {
            void_ffi::void_call_host_free(host as *mut void_ffi::VoidCallHost);
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callMediaConnect(
    mut env: JNIEnv,
    _class: JClass,
    tor: jlong,
    onion_address: JString,
    port: jint,
    media_secret: JByteArray,
    call_id: JByteArray,
    video: jboolean,
) -> jlong {
    let env = &mut env;
    guard(0, || {
        let address = read_string(env, &onion_address);
        let secret = read_bytes(env, &media_secret);
        let id = read_bytes(env, &call_id);
        if tor == 0 || secret.len() != 32 || id.len() != 16 {
            return 0;
        }
        let Ok(addr_c) = std::ffi::CString::new(address) else {
            return 0;
        };
        unsafe {
            let mut out: *mut void_ffi::VoidCallMedia = std::ptr::null_mut();
            if void_ffi::void_call_media_connect(
                tor as *const VoidTorHandle,
                addr_c.as_ptr(),
                port as u16,
                secret.as_ptr(),
                id.as_ptr(),
                video != JNI_FALSE,
                &mut out,
            ) == VoidStatus::Ok
            {
                out as jlong
            } else {
                0
            }
        }
    })
}

/// Sends one encoded audio frame. An empty array sends silence, which is what
/// holds the cadence constant while nobody is talking.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callMediaSend(
    mut env: JNIEnv,
    _class: JClass,
    media: jlong,
    audio: JByteArray,
) -> jboolean {
    let env = &mut env;
    guard(JNI_FALSE, || {
        if media == 0 {
            return JNI_FALSE;
        }
        let frame = read_bytes(env, &audio);
        unsafe {
            let ptr = if frame.is_empty() {
                std::ptr::null()
            } else {
                frame.as_ptr()
            };
            if void_ffi::void_call_media_send(
                media as *mut void_ffi::VoidCallMedia,
                ptr,
                frame.len(),
            ) == VoidStatus::Ok
            {
                JNI_TRUE
            } else {
                JNI_FALSE
            }
        }
    })
}

/// Receives one frame, waiting up to two seconds. The first byte is the
/// `VoidMediaRecv` status — 0 audio, 1 authenticated silence, 2 nothing, 3
/// closed — and the rest is the audio, present only for 0. One array rather
/// than a result object, because this runs fifty times a second.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callMediaRecv(
    mut env: JNIEnv,
    _class: JClass,
    media: jlong,
) -> jbyteArray {
    let env = &mut env;
    guard(std::ptr::null_mut(), || unsafe {
        let closed = void_ffi::VoidMediaRecv::Closed as u8;
        if media == 0 {
            return env
                .byte_array_from_slice(&[closed])
                .map(|a| a.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
        let mut audio = empty_bytes();
        let status =
            void_ffi::void_call_media_recv(media as *mut void_ffi::VoidCallMedia, &mut audio);
        let mut framed = Vec::with_capacity(1 + audio.len);
        framed.push(status as u8);
        if !audio.data.is_null() && audio.len > 0 {
            framed.extend_from_slice(std::slice::from_raw_parts(audio.data, audio.len));
        }
        void_ffi::void_free_bytes(audio);
        env.byte_array_from_slice(&framed)
            .map(|a| a.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}

/// Closes a call's media: a blocked `callMediaRecv` returns closed within
/// about a tenth of a second. Hang up with this, join the audio threads, then
/// `callMediaFree`.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callMediaClose(
    _env: JNIEnv,
    _class: JClass,
    media: jlong,
) {
    guard((), || unsafe {
        if media != 0 {
            void_ffi::void_call_media_close(media as *const void_ffi::VoidCallMedia);
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callMediaFree(
    _env: JNIEnv,
    _class: JClass,
    media: jlong,
) {
    guard((), || unsafe {
        if media != 0 {
            void_ffi::void_call_media_free(media as *mut void_ffi::VoidCallMedia);
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callPort(_env: JNIEnv, _class: JClass) -> jint {
    guard(0, || void_ffi::void_call_port() as jint)
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callFrameMs(_env: JNIEnv, _class: JClass) -> jlong {
    guard(0, || void_ffi::void_call_media_frame_ms() as jlong)
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callPayloadLen(_env: JNIEnv, _class: JClass) -> jint {
    guard(0, || void_ffi::void_call_media_payload_len() as jint)
}

/// Places a call. Writes the 16-byte call id and 32-byte media secret into the
/// caller-supplied arrays and returns true on success. `now` is in seconds.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_app_void_VoidCore_enginePlaceCall(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    fingerprint: JByteArray,
    onion_address: JString,
    port: jint,
    video: jboolean,
    now: jlong,
    out_call_id: JByteArray,
    out_media_secret: JByteArray,
) -> jboolean {
    let env = &mut env;
    guard(JNI_FALSE, || {
        let fp = read_bytes(env, &fingerprint);
        let address = read_string(env, &onion_address);
        if engine == 0 || fp.len() != 32 {
            return JNI_FALSE;
        }
        let Ok(addr_c) = std::ffi::CString::new(address) else {
            return JNI_FALSE;
        };
        let mut call_id = [0u8; 16];
        let mut secret = [0u8; 32];
        let ok = unsafe {
            void_ffi::void_engine_place_call(
                engine as *mut VoidEngine,
                fp.as_ptr(),
                addr_c.as_ptr(),
                port as u16,
                video != JNI_FALSE,
                now as u64,
                call_id.as_mut_ptr(),
                secret.as_mut_ptr(),
            ) == VoidStatus::Ok
        };
        if !ok {
            return JNI_FALSE;
        }
        if env
            .set_byte_array_region(&out_call_id, 0, &to_jbytes(&call_id))
            .is_err()
            || env
                .set_byte_array_region(&out_media_secret, 0, &to_jbytes(&secret))
                .is_err()
        {
            return JNI_FALSE;
        }
        JNI_TRUE
    })
}

/// Adds a contact to the call this engine hosts (D-053). Writes the leg's call
/// id and media secret as `enginePlaceCall` does. Returns the status: `Ok`,
/// `TooLarge` when the call is full, `Failed` otherwise.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_app_void_VoidCore_engineAddToCall(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    fingerprint: JByteArray,
    onion_address: JString,
    port: jint,
    now: jlong,
    out_call_id: JByteArray,
    out_media_secret: JByteArray,
) -> jint {
    let env = &mut env;
    guard(VoidStatus::Internal as jint, || {
        let fp = read_bytes(env, &fingerprint);
        let address = read_string(env, &onion_address);
        if engine == 0 || fp.len() != 32 {
            return VoidStatus::BadArgument as jint;
        }
        let Ok(addr_c) = std::ffi::CString::new(address) else {
            return VoidStatus::BadArgument as jint;
        };
        let mut call_id = [0u8; 16];
        let mut secret = [0u8; 32];
        let status = unsafe {
            void_ffi::void_engine_add_to_call(
                engine as *mut VoidEngine,
                fp.as_ptr(),
                addr_c.as_ptr(),
                port as u16,
                now as u64,
                call_id.as_mut_ptr(),
                secret.as_mut_ptr(),
            )
        };
        if status != VoidStatus::Ok {
            return status as jint;
        }
        if env
            .set_byte_array_region(&out_call_id, 0, &to_jbytes(&call_id))
            .is_err()
            || env
                .set_byte_array_region(&out_media_secret, 0, &to_jbytes(&secret))
                .is_err()
        {
            return VoidStatus::Internal as jint;
        }
        VoidStatus::Ok as jint
    })
}

/// How many more people the call this engine hosts can take (D-053).
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_engineCallRoom(
    _env: JNIEnv,
    _class: JClass,
    engine: jlong,
) -> jint {
    guard(0, || {
        if engine == 0 {
            return 0;
        }
        unsafe { void_ffi::void_engine_call_room(engine as *const VoidEngine) as jint }
    })
}

/// Answers a call. Writes the call id and media secret as `enginePlaceCall`
/// does, `outPortAndVideo[0]` the port and `[1]` 1 for a video call, and
/// returns the caller's onion address, or an empty string on failure.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_engineAnswerCall(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    fingerprint: JByteArray,
    out_call_id: JByteArray,
    out_media_secret: JByteArray,
    out_port_and_video: JIntArray,
) -> jstring {
    let env = &mut env;
    guard(std::ptr::null_mut(), || {
        let fp = read_bytes(env, &fingerprint);
        if engine == 0 || fp.len() != 32 {
            return new_jstring(env, "");
        }
        let mut call_id = [0u8; 16];
        let mut secret = [0u8; 32];
        let mut address = empty_bytes();
        let mut port: u16 = 0;
        let mut video = false;
        let ok = unsafe {
            void_ffi::void_engine_answer_call(
                engine as *mut VoidEngine,
                fp.as_ptr(),
                call_id.as_mut_ptr(),
                secret.as_mut_ptr(),
                &mut address,
                &mut port,
                &mut video,
            ) == VoidStatus::Ok
        };
        if !ok {
            return new_jstring(env, "");
        }
        if env
            .set_byte_array_region(&out_call_id, 0, &to_jbytes(&call_id))
            .is_err()
            || env
                .set_byte_array_region(&out_media_secret, 0, &to_jbytes(&secret))
                .is_err()
            || env
                .set_int_array_region(&out_port_and_video, 0, &[port as jint, jint::from(video)])
                .is_err()
        {
            unsafe { void_ffi::void_free_bytes(address) };
            return new_jstring(env, "");
        }
        unsafe { bytes_to_jstring(env, address) }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_engineEndCall(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    fingerprint: JByteArray,
    reason: jint,
) -> jboolean {
    let env = &mut env;
    guard(JNI_FALSE, || {
        let fp = read_bytes(env, &fingerprint);
        if engine == 0 || fp.len() != 32 {
            return JNI_FALSE;
        }
        let reason = match reason {
            1 => void_ffi::VoidCallEndReason::HungUp,
            2 => void_ffi::VoidCallEndReason::Declined,
            3 => void_ffi::VoidCallEndReason::Missed,
            5 => void_ffi::VoidCallEndReason::Busy,
            _ => void_ffi::VoidCallEndReason::Failed,
        };
        unsafe {
            if void_ffi::void_engine_end_call(engine as *mut VoidEngine, fp.as_ptr(), reason)
                == VoidStatus::Ok
            {
                JNI_TRUE
            } else {
                JNI_FALSE
            }
        }
    })
}

/// The caller has seen the callee's first authenticated media frame: the call
/// is answered. See `void_ffi::void_engine_mark_call_connected`.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_engineMarkCallConnected(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    fingerprint: JByteArray,
) -> jboolean {
    let env = &mut env;
    guard(JNI_FALSE, || {
        let fp = read_bytes(env, &fingerprint);
        if engine == 0 || fp.len() != 32 {
            return JNI_FALSE;
        }
        unsafe {
            if void_ffi::void_engine_mark_call_connected(engine as *mut VoidEngine, fp.as_ptr())
                == VoidStatus::Ok
            {
                JNI_TRUE
            } else {
                JNI_FALSE
            }
        }
    })
}

/// Drains call events. Layout is documented on
/// `void_ffi::void_engine_take_call_events`; Kotlin parses it in `Engine.kt`.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_engineTakeCallEvents(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
) -> jbyteArray {
    let env = &mut env;
    guard(std::ptr::null_mut(), || unsafe {
        if engine == 0 {
            return bytes_to_jbytearray(env, empty_bytes());
        }
        bytes_to_jbytearray(
            env,
            void_ffi::void_engine_take_call_events(engine as *mut VoidEngine),
        )
    })
}

// --- video calls (D-033) ---------------------------------------------------
//
// Encoded video units cross as byte arrays, the same way encoded audio does.
// Kotlin pushes what its encoder produced and takes what the other end sent;
// the lanes, the keyframe bookkeeping and the padding are all void-ffi's.

/// Queues one encoded video unit (H.264 Annex B). Returns the `VoidStatus`:
/// 0 queued, 2 dropped — encode a keyframe next — and 1 for a voice call.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callVideoPush(
    mut env: JNIEnv,
    _class: JClass,
    media: jlong,
    data: JByteArray,
    keyframe: jboolean,
    rotation: jint,
    timestamp_ms: jint,
) -> jint {
    let env = &mut env;
    guard(VoidStatus::Internal as jint, || {
        let unit = read_bytes(env, &data);
        if media == 0 || unit.is_empty() || !(0..=3).contains(&rotation) {
            return VoidStatus::BadArgument as jint;
        }
        unsafe {
            void_ffi::void_call_video_push(
                media as *const void_ffi::VoidCallMedia,
                unit.as_ptr(),
                unit.len(),
                keyframe != JNI_FALSE,
                rotation as u8,
                timestamp_ms as u32,
            ) as jint
        }
    })
}

/// Takes the next whole video unit the other end sent, or returns an empty
/// array if none is waiting. Framed as `u8(flags: bit 0 keyframe) ||
/// u8(rotation) || u32 LE(timestamp_ms) || data`, one array per unit.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callVideoTake(
    mut env: JNIEnv,
    _class: JClass,
    media: jlong,
) -> jbyteArray {
    let env = &mut env;
    guard(std::ptr::null_mut(), || unsafe {
        if media == 0 {
            return bytes_to_jbytearray(env, empty_bytes());
        }
        let mut data = empty_bytes();
        let (mut keyframe, mut rotation, mut timestamp) = (false, 0u8, 0u32);
        let got = void_ffi::void_call_video_take(
            media as *const void_ffi::VoidCallMedia,
            &mut data,
            &mut keyframe,
            &mut rotation,
            &mut timestamp,
        );
        if !got {
            void_ffi::void_free_bytes(data);
            return bytes_to_jbytearray(env, empty_bytes());
        }
        let mut framed = Vec::with_capacity(6 + data.len);
        framed.push(u8::from(keyframe));
        framed.push(rotation);
        framed.extend_from_slice(&timestamp.to_le_bytes());
        if !data.data.is_null() && data.len > 0 {
            framed.extend_from_slice(std::slice::from_raw_parts(data.data, data.len));
        }
        void_ffi::void_free_bytes(data);
        env.byte_array_from_slice(&framed)
            .map(|a| a.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}

/// Whether the next encoded frame should be a keyframe.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callVideoNeedsKeyframe(
    _env: JNIEnv,
    _class: JClass,
    media: jlong,
) -> jboolean {
    guard(JNI_FALSE, || unsafe {
        if media != 0
            && void_ffi::void_call_video_needs_keyframe(media as *const void_ffi::VoidCallMedia)
        {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    })
}

/// Tells the other end this camera is on or off.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callVideoSetCamera(
    _env: JNIEnv,
    _class: JClass,
    media: jlong,
    on: jboolean,
) {
    guard((), || unsafe {
        if media != 0 {
            void_ffi::void_call_video_set_camera(
                media as *const void_ffi::VoidCallMedia,
                on != JNI_FALSE,
            );
        }
    })
}

/// Whether the other end says its camera is off.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callVideoPeerCameraOff(
    _env: JNIEnv,
    _class: JClass,
    media: jlong,
) -> jboolean {
    guard(JNI_FALSE, || unsafe {
        if media != 0
            && void_ffi::void_call_video_peer_camera_off(media as *const void_ffi::VoidCallMedia)
        {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callVideoDisclosure(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let env = &mut env;
    guard(std::ptr::null_mut(), || unsafe {
        bytes_to_jstring(env, void_ffi::void_call_video_disclosure())
    })
}

// --- attachments (D-032) ---------------------------------------------------
//
// A file crosses as a path. The token and key stay in void-ffi's handle and
// the encrypted database; Kotlin holds a handle and a 16-byte id. Upload and
// download block for the whole transfer — call them off the main thread.

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_attachmentMaxBytes(
    _env: JNIEnv,
    _class: JClass,
) -> jlong {
    guard(0, || void_ffi::void_attachment_max_bytes() as jlong)
}

/// Seals the file at `path` for sending. Returns the handle, or 0;
/// `outStatus[0]` gets the `VoidStatus` (11 means too large).
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_app_void_VoidCore_enginePrepareAttachment(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    path: JString,
    name: JString,
    mime: JString,
    width: jint,
    height: jint,
    caption: JString,
    out_status: JIntArray,
) -> jlong {
    let env = &mut env;
    guard(0, || {
        let path = read_string(env, &path);
        let name = read_string(env, &name);
        let mime = read_string(env, &mime);
        let caption = read_string(env, &caption);
        let (status, handle) = match std::ffi::CString::new(path) {
            Ok(path_c) if engine != 0 => unsafe {
                let mut out: *mut void_ffi::VoidAttachment = std::ptr::null_mut();
                let status = void_ffi::void_engine_prepare_attachment(
                    engine as *const VoidEngine,
                    path_c.as_ptr(),
                    name.as_ptr(),
                    name.len(),
                    mime.as_ptr(),
                    mime.len(),
                    width.clamp(0, i32::from(u16::MAX)) as u16,
                    height.clamp(0, i32::from(u16::MAX)) as u16,
                    caption.as_ptr(),
                    caption.len(),
                    &mut out,
                );
                (status, out as jlong)
            },
            _ => (VoidStatus::BadArgument, 0),
        };
        let _ = env.set_int_array_region(&out_status, 0, &[status as jint]);
        if status == VoidStatus::Ok {
            handle
        } else {
            0
        }
    })
}

/// The attachment's 16-byte id, or an empty array.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_attachmentId(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jbyteArray {
    let env = &mut env;
    guard(std::ptr::null_mut(), || {
        let mut id = [0u8; 16];
        let ok = handle != 0
            && unsafe {
                void_ffi::void_attachment_id(
                    handle as *const void_ffi::VoidAttachment,
                    id.as_mut_ptr(),
                ) == VoidStatus::Ok
            };
        let bytes: &[u8] = if ok { &id } else { &[] };
        env.byte_array_from_slice(bytes)
            .map(|a| a.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}

/// Transfer progress packed into one long: chunks done in the high 32 bits,
/// chunks in all in the low 32. Safe from any thread.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_attachmentProgress(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jlong {
    guard(0, || unsafe {
        if handle == 0 {
            return 0;
        }
        let (mut done, mut total) = (0u32, 0u32);
        void_ffi::void_attachment_progress(
            handle as *const void_ffi::VoidAttachment,
            &mut done,
            &mut total,
        );
        ((u64::from(done) << 32) | u64::from(total)) as jlong
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_attachmentCancel(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    guard((), || unsafe {
        if handle != 0 {
            void_ffi::void_attachment_cancel(handle as *const void_ffi::VoidAttachment);
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_attachmentFree(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    guard((), || unsafe {
        if handle != 0 {
            void_ffi::void_attachment_free(handle as *mut void_ffi::VoidAttachment);
        }
    })
}

fn transfer(
    env: &mut JNIEnv,
    tor: jlong,
    onion_address: &JString,
    port: jint,
    handle: jlong,
    run: unsafe extern "C" fn(
        *const VoidTorHandle,
        *const std::os::raw::c_char,
        u16,
        *const void_ffi::VoidAttachment,
    ) -> VoidStatus,
) -> jint {
    let address = read_string(env, onion_address);
    let Ok(addr_c) = std::ffi::CString::new(address) else {
        return VoidStatus::BadArgument as jint;
    };
    if tor == 0 || handle == 0 {
        return VoidStatus::BadArgument as jint;
    }
    unsafe {
        run(
            tor as *const VoidTorHandle,
            addr_c.as_ptr(),
            port as u16,
            handle as *const void_ffi::VoidAttachment,
        ) as jint
    }
}

/// Uploads a prepared attachment over its own circuit. Blocks. Returns the
/// `VoidStatus`.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_attachmentUpload(
    mut env: JNIEnv,
    _class: JClass,
    tor: jlong,
    onion_address: JString,
    port: jint,
    handle: jlong,
) -> jint {
    let env = &mut env;
    guard(VoidStatus::Internal as jint, || {
        transfer(
            env,
            tor,
            &onion_address,
            port,
            handle,
            void_ffi::void_attachment_upload,
        )
    })
}

/// Downloads a received attachment over its own circuit. Blocks. Returns the
/// `VoidStatus` (7 means the relay no longer has it).
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_attachmentDownload(
    mut env: JNIEnv,
    _class: JClass,
    tor: jlong,
    onion_address: JString,
    port: jint,
    handle: jlong,
) -> jint {
    let env = &mut env;
    guard(VoidStatus::Internal as jint, || {
        transfer(
            env,
            tor,
            &onion_address,
            port,
            handle,
            void_ffi::void_attachment_download,
        )
    })
}

/// Sends an uploaded attachment's pointer. Returns the `VoidStatus`.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_engineSendAttachment(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    fingerprint: JByteArray,
    handle: jlong,
    now: jlong,
) -> jint {
    let env = &mut env;
    guard(VoidStatus::Internal as jint, || {
        let fp = read_bytes(env, &fingerprint);
        if engine == 0 || handle == 0 || fp.len() != 32 {
            return VoidStatus::BadArgument as jint;
        }
        let mut message_id = 0u64;
        unsafe {
            void_ffi::void_engine_send_attachment(
                engine as *mut VoidEngine,
                fp.as_ptr(),
                handle as *const void_ffi::VoidAttachment,
                now as u64,
                &mut message_id,
            ) as jint
        }
    })
}

/// A handle to an attachment in the history by its id, or 0.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_engineAttachmentOpen(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    id: JByteArray,
) -> jlong {
    let env = &mut env;
    guard(0, || {
        let id = read_bytes(env, &id);
        if engine == 0 || id.len() != 16 {
            return 0;
        }
        unsafe {
            let mut out: *mut void_ffi::VoidAttachment = std::ptr::null_mut();
            if void_ffi::void_engine_attachment_open(
                engine as *const VoidEngine,
                id.as_ptr(),
                &mut out,
            ) == VoidStatus::Ok
            {
                out as jlong
            } else {
                0
            }
        }
    })
}

/// Opens an attachment's local sealed copy into memory, or returns an empty
/// array if it is not here or does not authenticate.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_engineAttachmentRead(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    id: JByteArray,
) -> jbyteArray {
    let env = &mut env;
    guard(std::ptr::null_mut(), || {
        let id = read_bytes(env, &id);
        if engine == 0 || id.len() != 16 {
            return unsafe { bytes_to_jbytearray(env, empty_bytes()) };
        }
        unsafe {
            let mut out = empty_bytes();
            if void_ffi::void_engine_attachment_read(
                engine as *const VoidEngine,
                id.as_ptr(),
                &mut out,
            ) != VoidStatus::Ok
            {
                void_ffi::void_free_bytes(out);
                return bytes_to_jbytearray(env, empty_bytes());
            }
            bytes_to_jbytearray(env, out)
        }
    })
}

/// Writes an attachment out in the clear to `destPath`. Returns the
/// `VoidStatus`.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_engineAttachmentExport(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    id: JByteArray,
    dest_path: JString,
) -> jint {
    let env = &mut env;
    guard(VoidStatus::Internal as jint, || {
        let id = read_bytes(env, &id);
        let dest = read_string(env, &dest_path);
        let Ok(dest_c) = std::ffi::CString::new(dest) else {
            return VoidStatus::BadArgument as jint;
        };
        if engine == 0 || id.len() != 16 {
            return VoidStatus::BadArgument as jint;
        }
        unsafe {
            void_ffi::void_engine_attachment_export(
                engine as *const VoidEngine,
                id.as_ptr(),
                dest_c.as_ptr(),
            ) as jint
        }
    })
}

/// `set_byte_array_region` wants `i8`, and every buffer here is `u8`.
fn to_jbytes(bytes: &[u8]) -> Vec<i8> {
    bytes.iter().map(|b| *b as i8).collect()
}

// --- groups, managing contacts, the PIN, the recovery file, profile
// pictures, and switching a voice call to video (D-035, D-041, D-042, D-047) ---
//
// The rest of void-ffi, wrapped the same way. Statuses cross as the
// `VoidStatus` ordinal; 32-byte results go into an array the caller made,
// so no new result class is needed — nothing here for R8 to strip.

/// Wipe a buffer that held a PIN, a passphrase or a key.
fn wipe(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        *b = 0;
    }
    std::hint::black_box(&bytes);
}

/// A 32-byte fingerprint or group id from Kotlin, or `None` for any other
/// length.
fn read_id32(env: &mut JNIEnv, arr: &JByteArray) -> Option<[u8; 32]> {
    read_bytes(env, arr).try_into().ok()
}

/// Write `bytes` into the start of a Kotlin array the caller allocated.
fn write_out(env: &mut JNIEnv, out: &JByteArray, bytes: &[u8]) -> bool {
    env.set_byte_array_region(out, 0, &to_jbytes(bytes)).is_ok()
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_protocolVersion(
    _env: JNIEnv,
    _class: JClass,
) -> jint {
    guard(0, || jint::from(void_ffi::void_protocol_version()))
}

/// The groups this device knows. Layout on `void_ffi::void_engine_groups`.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_groups(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
) -> jbyteArray {
    let env = &mut env;
    guard(std::ptr::null_mut(), || unsafe {
        if engine == 0 {
            return bytes_to_jbytearray(env, empty_bytes());
        }
        bytes_to_jbytearray(
            env,
            void_ffi::void_engine_groups(engine as *const VoidEngine),
        )
    })
}

/// Make a group of the user and the contacts whose fingerprints are packed in
/// `members`. Writes its 32-byte id to `outId`. Returns the `VoidStatus`.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_createGroup(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    name: JString,
    members: JByteArray,
    now: jlong,
    out_id: JByteArray,
) -> jint {
    let env = &mut env;
    guard(VoidStatus::Internal as jint, || {
        let name = read_string(env, &name);
        let members = read_bytes(env, &members);
        let Ok(name_c) = std::ffi::CString::new(name) else {
            return VoidStatus::BadArgument as jint;
        };
        if engine == 0 || members.len() % 32 != 0 {
            return VoidStatus::BadArgument as jint;
        }
        let mut id = [0u8; 32];
        let status = unsafe {
            void_ffi::void_engine_create_group(
                engine as *mut VoidEngine,
                name_c.as_ptr(),
                if members.is_empty() {
                    std::ptr::null()
                } else {
                    members.as_ptr()
                },
                members.len() / 32,
                now as u64,
                id.as_mut_ptr(),
            )
        };
        if status == VoidStatus::Ok && !write_out(env, &out_id, &id) {
            return VoidStatus::Internal as jint;
        }
        status as jint
    })
}

/// Set who is in a group the user made: everyone but the user, packed.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_setGroupMembers(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    id: JByteArray,
    members: JByteArray,
    now: jlong,
) -> jint {
    let env = &mut env;
    guard(VoidStatus::Internal as jint, || {
        let id = read_id32(env, &id);
        let members = read_bytes(env, &members);
        let Some(id) = id else {
            return VoidStatus::BadArgument as jint;
        };
        if engine == 0 || members.len() % 32 != 0 {
            return VoidStatus::BadArgument as jint;
        }
        unsafe {
            void_ffi::void_engine_set_group_members(
                engine as *mut VoidEngine,
                id.as_ptr(),
                if members.is_empty() {
                    std::ptr::null()
                } else {
                    members.as_ptr()
                },
                members.len() / 32,
                now as u64,
            ) as jint
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_renameGroup(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    id: JByteArray,
    name: JString,
    now: jlong,
) -> jint {
    let env = &mut env;
    guard(VoidStatus::Internal as jint, || {
        let id = read_id32(env, &id);
        let name = read_string(env, &name);
        let (Some(id), Ok(name_c)) = (id, std::ffi::CString::new(name)) else {
            return VoidStatus::BadArgument as jint;
        };
        if engine == 0 {
            return VoidStatus::BadArgument as jint;
        }
        unsafe {
            void_ffi::void_engine_rename_group(
                engine as *mut VoidEngine,
                id.as_ptr(),
                name_c.as_ptr(),
                now as u64,
            ) as jint
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_leaveGroup(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    id: JByteArray,
    now: jlong,
) -> jint {
    let env = &mut env;
    guard(VoidStatus::Internal as jint, || {
        let Some(id) = read_id32(env, &id) else {
            return VoidStatus::BadArgument as jint;
        };
        if engine == 0 {
            return VoidStatus::BadArgument as jint;
        }
        unsafe {
            void_ffi::void_engine_leave_group(engine as *mut VoidEngine, id.as_ptr(), now as u64)
                as jint
        }
    })
}

/// `void_ffi::void_engine_confirm_invite_again`: connect with someone who is
/// already a contact, once the user has said to. Same result as
/// `confirmInvite`.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_confirmInviteAgain<'a>(
    mut env: JNIEnv<'a>,
    _class: JClass<'a>,
    engine_handle: jlong,
    fetch_id: JByteArray<'a>,
    local_name: JString<'a>,
    first_message: JString<'a>,
    now: jlong,
) -> JObject<'a> {
    let env = &mut env;
    guard(JObject::null(), || {
        let id = read_bytes(env, &fetch_id);
        let local_name = read_string(env, &local_name);
        let first_message = read_string(env, &first_message);
        let (Ok(name_c), Ok(msg_c)) = (
            std::ffi::CString::new(local_name),
            std::ffi::CString::new(first_message),
        ) else {
            return status_with_bytes(
                env,
                "app/void/NativeStartResult",
                VoidStatus::BadArgument,
                &[],
            );
        };
        if id.len() != 16 || engine_handle == 0 {
            return status_with_bytes(
                env,
                "app/void/NativeStartResult",
                VoidStatus::BadArgument,
                &[],
            );
        }
        let mut fingerprint = [0u8; 32];
        let status = unsafe {
            void_ffi::void_engine_confirm_invite_again(
                engine_handle as *mut VoidEngine,
                id.as_ptr(),
                name_c.as_ptr(),
                msg_c.as_ptr(),
                now as u64,
                fingerprint.as_mut_ptr(),
            )
        };
        let out: &[u8] = if status == VoidStatus::Ok {
            &fingerprint
        } else {
            &[]
        };
        status_with_bytes(env, "app/void/NativeStartResult", status, out)
    })
}

/// Records still to leave this phone for one contact, or -1.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_pendingRecords(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    fingerprint: JByteArray,
) -> jint {
    let env = &mut env;
    guard(-1, || {
        let Some(fp) = read_id32(env, &fingerprint) else {
            return -1;
        };
        if engine == 0 {
            return -1;
        }
        unsafe { void_ffi::void_engine_pending_records(engine as *const VoidEngine, fp.as_ptr()) }
    })
}

/// 1 if anything from this contact has arrived on the session the user sends
/// on, 0 if not, -1 on a bad argument.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_heardFrom(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    fingerprint: JByteArray,
) -> jint {
    let env = &mut env;
    guard(-1, || {
        let Some(fp) = read_id32(env, &fingerprint) else {
            return -1;
        };
        if engine == 0 {
            return -1;
        }
        unsafe { void_ffi::void_engine_heard_from(engine as *const VoidEngine, fp.as_ptr()) }
    })
}

/// Remove a contact; with `deleteHistory`, every message with them too.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_removeContact(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    fingerprint: JByteArray,
    delete_history: jboolean,
) -> jint {
    let env = &mut env;
    guard(VoidStatus::Internal as jint, || {
        let Some(fp) = read_id32(env, &fingerprint) else {
            return VoidStatus::BadArgument as jint;
        };
        if engine == 0 {
            return VoidStatus::BadArgument as jint;
        }
        unsafe {
            void_ffi::void_engine_remove_contact(
                engine as *mut VoidEngine,
                fp.as_ptr(),
                delete_history != JNI_FALSE,
            ) as jint
        }
    })
}

/// Remove a contact and refuse every connection from them from now on.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_blockContact(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    fingerprint: JByteArray,
    delete_history: jboolean,
    now: jlong,
) -> jint {
    let env = &mut env;
    guard(VoidStatus::Internal as jint, || {
        let Some(fp) = read_id32(env, &fingerprint) else {
            return VoidStatus::BadArgument as jint;
        };
        if engine == 0 {
            return VoidStatus::BadArgument as jint;
        }
        unsafe {
            void_ffi::void_engine_block_contact(
                engine as *mut VoidEngine,
                fp.as_ptr(),
                delete_history != JNI_FALSE,
                now as u64,
            ) as jint
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_unblockContact(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    fingerprint: JByteArray,
) -> jint {
    let env = &mut env;
    guard(VoidStatus::Internal as jint, || {
        let Some(fp) = read_id32(env, &fingerprint) else {
            return VoidStatus::BadArgument as jint;
        };
        if engine == 0 {
            return VoidStatus::BadArgument as jint;
        }
        unsafe {
            void_ffi::void_engine_unblock_contact(engine as *mut VoidEngine, fp.as_ptr()) as jint
        }
    })
}

/// Everyone the user blocked. Layout on `void_ffi::void_engine_blocked_contacts`.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_blockedContacts(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
) -> jbyteArray {
    let env = &mut env;
    guard(std::ptr::null_mut(), || unsafe {
        if engine == 0 {
            return bytes_to_jbytearray(env, empty_bytes());
        }
        bytes_to_jbytearray(
            env,
            void_ffi::void_engine_blocked_contacts(engine as *const VoidEngine),
        )
    })
}

/// The history setting's code (1 a day … 5 until deleted), or 0.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_retention(
    _env: JNIEnv,
    _class: JClass,
    engine: jlong,
) -> jint {
    guard(0, || unsafe {
        if engine == 0 {
            return 0;
        }
        jint::from(void_ffi::void_engine_retention(engine as *const VoidEngine))
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_setRetention(
    _env: JNIEnv,
    _class: JClass,
    engine: jlong,
    code: jint,
    now: jlong,
) -> jint {
    guard(VoidStatus::Internal as jint, || {
        let Ok(code) = u8::try_from(code) else {
            return VoidStatus::BadArgument as jint;
        };
        if engine == 0 {
            return VoidStatus::BadArgument as jint;
        }
        unsafe {
            void_ffi::void_engine_set_retention(engine as *mut VoidEngine, code, now as u64) as jint
        }
    })
}

/// A conversation's disappearing-message timer, for both people in it.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_setDisappearingTimer(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    fingerprint: JByteArray,
    code: jint,
    now: jlong,
) -> jint {
    let env = &mut env;
    guard(VoidStatus::Internal as jint, || {
        let Some(fp) = read_id32(env, &fingerprint) else {
            return VoidStatus::BadArgument as jint;
        };
        let Ok(code) = u8::try_from(code) else {
            return VoidStatus::BadArgument as jint;
        };
        if engine == 0 {
            return VoidStatus::BadArgument as jint;
        }
        unsafe {
            void_ffi::void_engine_set_disappearing_timer(
                engine as *mut VoidEngine,
                fp.as_ptr(),
                code,
                now as u64,
            ) as jint
        }
    })
}

/// Mark a conversation read and send a read receipt if allowed (D-051).
/// How many messages changed, or -1.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_markRead(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    fingerprint: JByteArray,
) -> jint {
    let env = &mut env;
    guard(-1, || {
        let Some(fp) = read_id32(env, &fingerprint) else {
            return -1;
        };
        if engine == 0 {
            return -1;
        }
        unsafe { void_ffi::void_engine_mark_read(engine as *mut VoidEngine, fp.as_ptr()) }
    })
}

/// Whether read receipts are on (D-051).
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_readReceipts(
    _env: JNIEnv,
    _class: JClass,
    engine: jlong,
) -> jboolean {
    guard(0, || unsafe {
        if engine == 0 {
            return 0;
        }
        u8::from(void_ffi::void_engine_read_receipts(
            engine as *const VoidEngine,
        ))
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_setReadReceipts(
    _env: JNIEnv,
    _class: JClass,
    engine: jlong,
    on: jboolean,
) -> jint {
    guard(VoidStatus::Internal as jint, || {
        if engine == 0 {
            return VoidStatus::BadArgument as jint;
        }
        unsafe {
            void_ffi::void_engine_set_read_receipts(engine as *mut VoidEngine, on != 0) as jint
        }
    })
}

/// Bit 0: a PIN is set. Bit 1: a duress PIN too.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_pinState(
    _env: JNIEnv,
    _class: JClass,
    engine: jlong,
) -> jint {
    guard(0, || unsafe {
        if engine == 0 {
            return 0;
        }
        jint::from(void_ffi::void_engine_pin_state(engine as *const VoidEngine))
    })
}

/// Set the PIN and, unless `duress` is empty, a duress PIN. About a second of
/// Argon2id: never on the main thread. Both copies are wiped here; the
/// caller wipes its own.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_setPin(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    unlock: JByteArray,
    duress: JByteArray,
) -> jint {
    let env = &mut env;
    guard(VoidStatus::Internal as jint, || {
        let mut unlock = read_bytes(env, &unlock);
        let mut duress = read_bytes(env, &duress);
        let status = if engine == 0 || unlock.is_empty() {
            VoidStatus::BadArgument
        } else {
            let (duress_ptr, duress_len) = if duress.is_empty() {
                (std::ptr::null(), 0)
            } else {
                (duress.as_ptr(), duress.len())
            };
            unsafe {
                void_ffi::void_engine_set_pin(
                    engine as *mut VoidEngine,
                    unlock.as_ptr(),
                    unlock.len(),
                    duress_ptr,
                    duress_len,
                )
            }
        };
        wipe(&mut unlock);
        wipe(&mut duress);
        status as jint
    })
}

#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_clearPin(
    _env: JNIEnv,
    _class: JClass,
    engine: jlong,
) -> jint {
    guard(VoidStatus::Internal as jint, || unsafe {
        if engine == 0 {
            return VoidStatus::BadArgument as jint;
        }
        void_ffi::void_engine_clear_pin(engine as *mut VoidEngine) as jint
    })
}

/// Classify a PIN typed at the lock screen: the `VoidPinOutcome` ordinal —
/// 0 unlock, 1 duress, 2 wrong, 3 error. About a second whatever it is.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_checkPin(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    pin: JByteArray,
) -> jint {
    let env = &mut env;
    guard(VoidPinOutcome::Error as jint, || {
        let mut pin = read_bytes(env, &pin);
        let outcome = if engine == 0 {
            VoidPinOutcome::Error
        } else {
            unsafe {
                void_ffi::void_engine_check_pin(
                    engine as *const VoidEngine,
                    pin.as_ptr(),
                    pin.len(),
                )
            }
        };
        wipe(&mut pin);
        outcome as jint
    })
}

/// A recovery file sealed under `passphrase`, or an empty array;
/// `outStatus[0]` gets the `VoidStatus`. A second or two of Argon2id.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_engineExport(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    passphrase: JByteArray,
    include_messages: jboolean,
    out_status: JIntArray,
) -> jbyteArray {
    let env = &mut env;
    guard(std::ptr::null_mut(), || {
        let mut pass = read_bytes(env, &passphrase);
        let mut out = empty_bytes();
        let status = if engine == 0 || pass.is_empty() {
            VoidStatus::BadArgument
        } else {
            unsafe {
                void_ffi::void_engine_export(
                    engine as *const VoidEngine,
                    pass.as_ptr(),
                    pass.len(),
                    include_messages != JNI_FALSE,
                    &mut out,
                )
            }
        };
        wipe(&mut pass);
        let _ = env.set_int_array_region(&out_status, 0, &[status as jint]);
        unsafe { bytes_to_jbytearray(env, out) }
    })
}

/// Replace this phone's fresh, unused Void with one restored from a recovery
/// file. Returns the new engine's handle, or 0; `outStatus[0]` gets the
/// `VoidStatus` — `FAILED` if this Void was used, `BAD_PASSPHRASE` for a
/// wrong passphrase or a damaged file. Arguments as for `engineOpen`.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_app_void_VoidCore_engineImport(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    kek: JByteArray,
    backing: jint,
    archive: JByteArray,
    passphrase: JByteArray,
    now_ms: jlong,
    out_status: JIntArray,
) -> jlong {
    let env = &mut env;
    guard(0, || {
        let dir = read_string(env, &data_dir);
        let mut key = read_bytes(env, &kek);
        let archive = read_bytes(env, &archive);
        let mut pass = read_bytes(env, &passphrase);
        let backing = match backing {
            0 => VoidVaultBacking::SecureEnclave,
            1 => VoidVaultBacking::StrongBox,
            2 => VoidVaultBacking::Tee,
            _ => VoidVaultBacking::Software,
        };
        let mut out: *mut VoidEngine = std::ptr::null_mut();
        let status = match std::ffi::CString::new(dir) {
            Ok(dir_c) if key.len() == 32 && !pass.is_empty() => unsafe {
                void_ffi::void_engine_import(
                    dir_c.as_ptr(),
                    key.as_ptr(),
                    backing,
                    archive.as_ptr(),
                    archive.len(),
                    pass.as_ptr(),
                    pass.len(),
                    now_ms as u64,
                    &mut out,
                )
            },
            _ => VoidStatus::BadArgument,
        };
        wipe(&mut key);
        wipe(&mut pass);
        let _ = env.set_int_array_region(&out_status, 0, &[status as jint]);
        if status == VoidStatus::Ok {
            out as jlong
        } else {
            0
        }
    })
}

/// This engine's own fingerprint, 32 bytes, or an empty array.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_ownFingerprint(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
) -> jbyteArray {
    let env = &mut env;
    guard(std::ptr::null_mut(), || {
        let mut fp = [0u8; 32];
        let ok = engine != 0
            && unsafe {
                void_ffi::void_engine_own_fingerprint(engine as *const VoidEngine, fp.as_mut_ptr())
                    == VoidStatus::Ok
            };
        let bytes: &[u8] = if ok { &fp } else { &[] };
        env.byte_array_from_slice(bytes)
            .map(|a| a.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}

/// Make an uploaded attachment this user's profile picture, or — with a 0
/// handle — remove it, and tell every contact.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_setProfilePicture(
    _env: JNIEnv,
    _class: JClass,
    engine: jlong,
    handle: jlong,
    now: jlong,
) -> jint {
    guard(VoidStatus::Internal as jint, || unsafe {
        if engine == 0 {
            return VoidStatus::BadArgument as jint;
        }
        void_ffi::void_engine_set_profile_picture(
            engine as *mut VoidEngine,
            handle as *const void_ffi::VoidAttachment,
            now as u64,
        ) as jint
    })
}

/// Send this user's picture to one contact just made.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_sendProfilePicture(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
    fingerprint: JByteArray,
    now: jlong,
) -> jint {
    let env = &mut env;
    guard(VoidStatus::Internal as jint, || {
        let Some(fp) = read_id32(env, &fingerprint) else {
            return VoidStatus::BadArgument as jint;
        };
        if engine == 0 {
            return VoidStatus::BadArgument as jint;
        }
        unsafe {
            void_ffi::void_engine_send_profile_picture(
                engine as *mut VoidEngine,
                fp.as_ptr(),
                now as u64,
            ) as jint
        }
    })
}

/// Every profile picture this device knows: 49-byte entries. Layout on
/// `void_ffi::void_engine_profile_pictures`.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_profilePictures(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
) -> jbyteArray {
    let env = &mut env;
    guard(std::ptr::null_mut(), || unsafe {
        if engine == 0 {
            return bytes_to_jbytearray(env, empty_bytes());
        }
        bytes_to_jbytearray(
            env,
            void_ffi::void_engine_profile_pictures(engine as *const VoidEngine),
        )
    })
}

/// Contacts whose picture changed since last asked: 32 bytes each.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_takeProfileChanges(
    mut env: JNIEnv,
    _class: JClass,
    engine: jlong,
) -> jbyteArray {
    let env = &mut env;
    guard(std::ptr::null_mut(), || unsafe {
        if engine == 0 {
            return bytes_to_jbytearray(env, empty_bytes());
        }
        bytes_to_jbytearray(
            env,
            void_ffi::void_engine_take_profile_changes(engine as *mut VoidEngine),
        )
    })
}

/// Remove sealed copies no message points at any more.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_sweepAttachments(
    _env: JNIEnv,
    _class: JClass,
    engine: jlong,
) -> jint {
    guard(VoidStatus::Internal as jint, || unsafe {
        if engine == 0 {
            return VoidStatus::BadArgument as jint;
        }
        void_ffi::void_engine_sweep_attachments(engine as *const VoidEngine) as jint
    })
}

/// Whether the other end can take a switch to video mid-call (D-041).
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callMediaPeerCanSwitch(
    _env: JNIEnv,
    _class: JClass,
    media: jlong,
) -> jboolean {
    guard(JNI_FALSE, || unsafe {
        if media != 0
            && void_ffi::void_call_media_peer_can_switch(media as *const void_ffi::VoidCallMedia)
        {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    })
}

/// Start sending video on a voice call. Returns the `VoidStatus`: OK once
/// under way, FAILED if the other end cannot take it.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callVideoStartSending(
    _env: JNIEnv,
    _class: JClass,
    media: jlong,
) -> jint {
    guard(VoidStatus::Internal as jint, || unsafe {
        if media == 0 {
            return VoidStatus::BadArgument as jint;
        }
        void_ffi::void_call_video_start_sending(media as *const void_ffi::VoidCallMedia) as jint
    })
}

/// Whether this end sends video-call-size frames.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callMediaSendsVideo(
    _env: JNIEnv,
    _class: JClass,
    media: jlong,
) -> jboolean {
    guard(JNI_FALSE, || unsafe {
        if media != 0
            && void_ffi::void_call_media_sends_video(media as *const void_ffi::VoidCallMedia)
        {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    })
}

/// Whether the other end sends video-call-size frames.
#[no_mangle]
pub extern "system" fn Java_app_void_VoidCore_callMediaReceivesVideo(
    _env: JNIEnv,
    _class: JClass,
    media: jlong,
) -> jboolean {
    guard(JNI_FALSE, || unsafe {
        if media != 0
            && void_ffi::void_call_media_receives_video(media as *const void_ffi::VoidCallMedia)
        {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    })
}
