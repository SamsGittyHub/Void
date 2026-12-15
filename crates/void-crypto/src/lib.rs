//! # void-crypto
//!
//! Cryptographic primitives for Void.
//!
//! ## Scope and honesty statement
//!
//! Per NFR-SEC-01 every algorithm here is a finalized standard or a widely
//! reviewed construction. There is **no novel cryptography**: no new modes, no
//! new curves, no "improved" KDF chains. What is novel is only the *assembly*
//! of these standard pieces, which is what `void-proto` documents and what an
//! auditor reviews.
//!
//! ## Where each primitive comes from (`docs/DECISIONS.md#d-045`)
//!
//! | Primitive | Standard | Implementation |
//! |---|---|---|
//! | SHA-256 / SHA-512 | FIPS 180-4 | RustCrypto `sha2` |
//! | SHA3-256 / SHA3-512 / SHAKE | FIPS 202 | RustCrypto `sha3`, `shake` |
//! | BLAKE3 (hash + keyed + derive_key) | BLAKE3 spec | `blake3`, the BLAKE3 team's crate |
//! | HMAC-SHA-256, HKDF-SHA-256 | RFC 2104 / RFC 5869 | RustCrypto `hmac`, `hkdf` |
//! | ChaCha20-Poly1305, XChaCha20-Poly1305 | RFC 8439 / draft-irtf-cfrg-xchacha | RustCrypto `chacha20poly1305` (audited by NCC Group, 2020) |
//! | X25519 | RFC 7748 | `x25519-dalek` on `curve25519-dalek` |
//! | Ed25519 | RFC 8032 | `ed25519-dalek` on `curve25519-dalek` |
//! | Argon2id | RFC 9106 | RustCrypto `argon2` |
//! | ML-KEM-1024 | FIPS 203 | RustCrypto `ml-kem` |
//! | ML-DSA-87 | FIPS 204 | RustCrypto `ml-dsa` |
//! | constant-time compare, wiping, entropy | — | `subtle`, `zeroize`, `getrandom` |
//!
//! Until D-045 everything above ML-KEM in that table was this project's own
//! code, written when the build had no network and could take no
//! dependencies. Each is now the crate in the right-hand column, most of
//! which Arti already compiled into the app for Tor. The functions this crate
//! exports did not change, so nothing above it did; the published test
//! vectors in each module still run, now as checks on the wrapping, and
//! before the swap the old code was compared with the new on random inputs
//! and agreed everywhere except Argon2id, which was wrong (see its module).
//! Which crates are allowed here, and at exactly which versions, is enforced
//! by `scripts/check_deps.sh`.
//!
//! ## The post-quantum implementations (`docs/DECISIONS.md#d-006`)
//!
//! `mlkem` and `mldsa` are thin wrappers over the RustCrypto `ml-kem` and
//! `ml-dsa` crates. They are not this codebase's own implementations, and
//! this codebase does not claim to have validated them against NIST's ACVP
//! vector set itself; that is upstream's claim to make, not this one's.
//!
//! What *was* here through most of this project's development — a
//! clean-room implementation written directly from FIPS 203 and FIPS 204 —
//! is kept as `mlkem_reference` and `mldsa_reference`, compiled only for
//! tests, purely as a differential-test oracle: `differential.rs` runs both
//! implementations against the same deterministic inputs and asserts
//! agreement. It passes.
//!
//! Everything above the `Kem` and `SignatureScheme` traits — all of
//! `void-proto` and everything built on it — is written against `mlkem` and
//! `mldsa`'s function signatures, not their internals. The ML-KEM
//! decapsulation key and the ML-DSA secret key are stored as their 64-byte
//! and 32-byte seeds rather than their expanded forms (see each module's
//! docs), and ML-DSA signing is deterministic rather than hedged
//! (`docs/DECISIONS.md#d-018`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(not(feature = "std"), no_std)]
// These lints are correct for ordinary Rust and wrong here.
//
// `needless_range_loop` wants iterator adapters where the test-only reference
// implementations (`mlkem_reference`, `mldsa_reference`) write
// `for i in 0..8 { h[i] = ... }`. Every such loop transcribes a line of FIPS
// 203 or FIPS 204, and the indexed form is what a reviewer checking the code
// against the standard needs to see.
#![allow(clippy::needless_range_loop)]

extern crate alloc;

pub mod aead;
pub mod argon2;
pub mod blake3;
pub mod ct;
#[cfg(test)]
mod differential;
pub mod ed25519;
pub mod hkdf;
pub mod hmac;
pub mod kdf;
pub mod mldsa;
/// The clean-room ML-DSA-87 implementation `mldsa` used to be, kept only as a
/// differential-test oracle (`docs/DECISIONS.md#d-006`). Not compiled outside
/// tests: it has no reason to ship.
#[cfg(test)]
mod mldsa_reference;
pub mod mlkem;
/// The clean-room ML-KEM-1024 implementation `mlkem` used to be, kept only as
/// a differential-test oracle (`docs/DECISIONS.md#d-006`). Not compiled
/// outside tests: it has no reason to ship.
#[cfg(test)]
mod mlkem_reference;
pub mod rand;
pub mod sha2;
pub mod sha3;
pub mod traits;
pub mod x25519;
pub mod zeroize;

pub use traits::{Kem, SignatureScheme};
pub use zeroize::{Zeroize, Zeroizing};

/// Errors returned by primitives in this crate.
///
/// Deliberately coarse. A caller must not be able to distinguish *why* a
/// decryption failed, because that distinction is exactly what padding-oracle
/// and invalid-curve attacks feed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// Authentication failed, or the input was malformed. These are one error
    /// on purpose.
    Invalid,
    /// An input buffer had the wrong length for the algorithm.
    BadLength,
    /// The system entropy source was unavailable. Fail closed; never fall back
    /// to a weaker source.
    NoEntropy,
}

impl core::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CryptoError::Invalid => f.write_str("invalid ciphertext or input"),
            CryptoError::BadLength => f.write_str("incorrect input length"),
            CryptoError::NoEntropy => f.write_str("system entropy source unavailable"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for CryptoError {}

/// Result alias for this crate.
pub type Result<T> = core::result::Result<T, CryptoError>;
