//! SHA-256 and SHA-512 (FIPS 180-4), from RustCrypto's `sha2`.
//!
//! SHA-256 backs HMAC/HKDF (NFR-SEC-01 keeps HKDF-SHA-256 specifically because
//! it is the construction auditors have the most tooling for). SHA-512 is
//! required by Ed25519 (RFC 8032), which `ed25519-dalek` now computes itself.
//!
//! These were this crate's own implementations until D-045; they are now thin
//! wrappers over the `sha2` crate Arti already builds into the app, so the
//! code an auditor has to read for them is upstream's, not this project's.
//! The published vectors below still run, now as a check on the wrapping.

use alloc::vec::Vec;

use sha2::Digest;

/// Streaming SHA-256.
#[derive(Clone, Default)]
pub struct Sha256(sha2::Sha256);

impl Sha256 {
    /// Digest length in bytes.
    pub const OUTPUT_LEN: usize = 32;
    /// Block length in bytes.
    pub const BLOCK_LEN: usize = 64;

    /// A fresh hasher.
    #[must_use]
    pub fn new() -> Self {
        Sha256(sha2::Sha256::new())
    }

    /// Absorb input.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Finish and return the digest.
    #[must_use]
    pub fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }

    /// One-shot.
    #[must_use]
    pub fn digest(data: &[u8]) -> [u8; 32] {
        sha2::Sha256::digest(data).into()
    }

    /// One-shot over several parts.
    #[must_use]
    pub fn digest_parts(parts: &[&[u8]]) -> [u8; 32] {
        let mut h = Sha256::new();
        for p in parts {
            h.update(p);
        }
        h.finalize()
    }
}

/// Streaming SHA-512.
#[derive(Clone, Default)]
pub struct Sha512(sha2::Sha512);

impl Sha512 {
    /// Digest length in bytes.
    pub const OUTPUT_LEN: usize = 64;
    /// Block length in bytes.
    pub const BLOCK_LEN: usize = 128;

    /// A fresh hasher.
    #[must_use]
    pub fn new() -> Self {
        Sha512(sha2::Sha512::new())
    }

    /// Absorb input.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Finish and return the digest.
    #[must_use]
    pub fn finalize(self) -> [u8; 64] {
        self.0.finalize().into()
    }

    /// One-shot.
    #[must_use]
    pub fn digest(data: &[u8]) -> [u8; 64] {
        sha2::Sha512::digest(data).into()
    }

    /// One-shot over several parts.
    #[must_use]
    pub fn digest_parts(parts: &[&[u8]]) -> [u8; 64] {
        let mut h = Sha512::new();
        for p in parts {
            h.update(p);
        }
        h.finalize()
    }
}

/// Lowercase hex, for test vectors and fingerprint rendering.
#[must_use]
pub fn hex(bytes: &[u8]) -> alloc::string::String {
    use core::fmt::Write;
    let mut s = alloc::string::String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{:02x}", b);
    }
    s
}

/// Parse lowercase or uppercase hex. Returns `None` on malformed input.
#[must_use]
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_published_vectors() {
        assert_eq!(
            hex(&Sha256::digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&Sha256::digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn sha256_million_a() {
        let mut h = Sha256::new();
        for _ in 0..1000 {
            h.update(&[b'a'; 1000]);
        }
        assert_eq!(
            hex(&h.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn sha512_published_vectors() {
        assert_eq!(
            hex(&Sha512::digest(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
                .replace(['\n', ' '], "")
        );
        assert_eq!(
            hex(&Sha512::digest(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
                .replace(['\n', ' '], "")
        );
    }

    #[test]
    fn streaming_matches_oneshot() {
        let data: alloc::vec::Vec<u8> = (0u8..=255).cycle().take(1000).collect();
        for split in [0usize, 1, 63, 64, 65, 127, 128, 500, 999] {
            let mut h = Sha256::new();
            h.update(&data[..split]);
            h.update(&data[split..]);
            assert_eq!(h.finalize(), Sha256::digest(&data), "split {split}");

            let mut h5 = Sha512::new();
            h5.update(&data[..split]);
            h5.update(&data[split..]);
            assert_eq!(h5.finalize(), Sha512::digest(&data), "split {split}");
        }
    }

    #[test]
    fn hex_roundtrip() {
        let b = [0xde, 0xad, 0xbe, 0xef];
        assert_eq!(hex(&b), "deadbeef");
        assert_eq!(unhex("deadbeef").unwrap(), b);
        assert!(unhex("abc").is_none());
        assert!(unhex("zz").is_none());
    }
}
