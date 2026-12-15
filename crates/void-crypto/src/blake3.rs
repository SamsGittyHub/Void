//! BLAKE3, including keyed hashing and `derive_key`, from the official `blake3`
//! crate.
//!
//! NFR-SEC-01 selects BLAKE3 for general-purpose and keyed hashing. Void uses
//! it for:
//!
//! - the transcript hash in the PQXDH-style handshake (`void-proto::handshake`),
//! - fingerprint derivation for FR-ID-03,
//! - the record-key stream in `void-proto::record`,
//! - domain-separated subkey derivation via `derive_key`, which gives us
//!   labelled key separation without inventing a KDF.
//!
//! HKDF-SHA-256 is kept alongside it for the ratchet chains, because that is
//! the construction the Double Ratchet specification and every reviewer of it
//! expect to see (NFR-SEC-01: no novel cryptography includes not making
//! gratuitous substitutions in a well-analysed protocol).
//!
//! Until D-045 this was this project's own BLAKE3. It is now the BLAKE3
//! team's reference crate behind the same functions. Before the swap the old
//! code was run against it on random inputs of every length up to several
//! chunks, in every mode, and agreed on all of them — so fingerprints, queue
//! ids and stored keys made before the swap are the ones made after it.

use alloc::vec::Vec;

/// Key length for keyed hashing.
pub const KEY_LEN: usize = 32;

/// Streaming BLAKE3 hasher.
#[derive(Clone, Default)]
pub struct Hasher(blake3::Hasher);

impl Hasher {
    /// Unkeyed BLAKE3.
    #[must_use]
    pub fn new() -> Self {
        Hasher(blake3::Hasher::new())
    }

    /// Keyed BLAKE3 with a 32-byte key. This is a PRF; use it wherever a MAC
    /// over non-secret-length data is needed.
    #[must_use]
    pub fn new_keyed(key: &[u8; KEY_LEN]) -> Self {
        Hasher(blake3::Hasher::new_keyed(key))
    }

    /// BLAKE3 `derive_key` mode. `context` must be a hardcoded, globally
    /// unique, application-specific string — never attacker-influenced.
    #[must_use]
    pub fn new_derive_key(context: &str) -> Self {
        Hasher(blake3::Hasher::new_derive_key(context))
    }

    /// Absorb input.
    pub fn update(&mut self, input: &[u8]) {
        self.0.update(input);
    }

    /// Write output of any length (XOF mode).
    pub fn finalize_xof(&self, out: &mut [u8]) {
        self.0.finalize_xof().fill(out);
    }

    /// Standard 32-byte output.
    #[must_use]
    pub fn finalize(&self) -> [u8; 32] {
        *self.0.finalize().as_bytes()
    }
}

/// One-shot unkeyed BLAKE3.
#[must_use]
pub fn hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// One-shot unkeyed BLAKE3 over several parts.
#[must_use]
pub fn hash_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Hasher::new();
    for p in parts {
        h.update(p);
    }
    h.finalize()
}

/// One-shot keyed BLAKE3 (a PRF / MAC).
#[must_use]
pub fn keyed_hash(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(key, data).as_bytes()
}

/// One-shot keyed BLAKE3 over several parts.
#[must_use]
pub fn keyed_hash_parts(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Hasher::new_keyed(key);
    for p in parts {
        h.update(p);
    }
    h.finalize()
}

/// BLAKE3 `derive_key`: domain-separated subkey derivation.
#[must_use]
pub fn derive_key(context: &str, key_material: &[u8], out_len: usize) -> Vec<u8> {
    let mut h = Hasher::new_derive_key(context);
    h.update(key_material);
    let mut out = alloc::vec![0u8; out_len];
    h.finalize_xof(&mut out);
    out
}

/// BLAKE3 `derive_key` producing exactly 32 bytes.
#[must_use]
pub fn derive_key_32(context: &str, key_material: &[u8]) -> [u8; 32] {
    blake3::derive_key(context, key_material)
}

/// BLAKE3 XOF over arbitrary data.
#[must_use]
pub fn hash_xof(data: &[u8], out_len: usize) -> Vec<u8> {
    let mut h = Hasher::new();
    h.update(data);
    let mut out = alloc::vec![0u8; out_len];
    h.finalize_xof(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha2::hex;

    #[test]
    fn published_vectors_empty_and_short() {
        assert_eq!(
            hex(&hash(b"")),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            hex(&hash(b"abc")),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
        assert_eq!(
            hex(&hash(b"IETF")),
            "83a2de1ee6f4e6ab686889248f4ec0cf4cc5709446a682ffd1cbb4d6165181e2"
        );
    }

    #[test]
    fn multi_chunk_input() {
        // Exercises the chunk tree: > 1 KiB forces parent nodes.
        let data: Vec<u8> = (0..251u32).map(|i| i as u8).cycle().take(3072).collect();
        let one = hash(&data);
        let mut h = Hasher::new();
        for c in data.chunks(97) {
            h.update(c);
        }
        assert_eq!(h.finalize(), one, "streaming must match one-shot");
    }

    #[test]
    fn xof_is_prefix_consistent() {
        let long = hash_xof(b"void", 131);
        assert_eq!(&long[..32], &hash(b"void")[..]);
    }

    #[test]
    fn keyed_and_derive_are_domain_separated() {
        let key = [7u8; 32];
        let a = keyed_hash(&key, b"m");
        let b = hash(b"m");
        assert_ne!(a, b);
        let d1 = derive_key("void 2026 test one", b"m", 32);
        let d2 = derive_key("void 2026 test two", b"m", 32);
        assert_ne!(d1, d2, "different contexts must give different keys");
    }

    #[test]
    fn exact_chunk_boundary() {
        for n in [1023usize, 1024, 1025, 2048, 2049] {
            let data = alloc::vec![0xABu8; n];
            let mut h = Hasher::new();
            h.update(&data[..n / 2]);
            h.update(&data[n / 2..]);
            assert_eq!(h.finalize(), hash(&data), "n = {n}");
        }
    }
}
