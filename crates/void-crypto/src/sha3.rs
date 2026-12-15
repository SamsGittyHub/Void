//! SHA-3 and the SHAKE XOFs (FIPS 202), from RustCrypto's `sha3` and `shake`.
//!
//! Void does not use SHA-3 for its own KDF chains — those are HKDF-SHA-256 and
//! BLAKE3, chosen in NFR-SEC-01 for reviewability and speed. SHA-3 is here
//! because FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) *mandate* it: their
//! sampling, hashing, and expansion steps are defined in terms of SHA3-256,
//! SHA3-512, SHAKE128, and SHAKE256. The shipping ML-KEM and ML-DSA bring
//! their own; what is here serves the test-only reference implementations
//! (`mlkem_reference`, `mldsa_reference`) the differential tests compare them
//! with.
//!
//! This crate's own Keccak was replaced by these wrappers in D-045. The
//! published vectors below still run against them.

use alloc::vec::Vec;

use sha3::Digest;
use shake::{ExtendableOutput, Update, XofReader};

/// SHA3-256.
#[must_use]
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    sha3::Sha3_256::digest(data).into()
}

/// SHA3-512.
#[must_use]
pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    sha3::Sha3_512::digest(data).into()
}

/// SHA3-256 over several parts, as if concatenated.
#[must_use]
pub fn sha3_256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = sha3::Sha3_256::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}

/// SHA3-512 over several parts, as if concatenated.
#[must_use]
pub fn sha3_512_parts(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = sha3::Sha3_512::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}

/// An XOF that absorbs until the first squeeze and squeezes from then on —
/// the shape FIPS 203 and 204 use, where a stream is read in pieces.
#[derive(Clone)]
enum Xof<const RATE: usize> {
    Absorbing(shake::Shake<RATE>),
    Squeezing(shake::ShakeReader<RATE>),
}

impl<const RATE: usize> Xof<RATE> {
    fn update(&mut self, data: &[u8]) {
        match self {
            Xof::Absorbing(h) => h.update(data),
            // As with any sponge, absorbing after squeezing is a programming
            // error, never something input can cause.
            Xof::Squeezing(_) => panic!("SHAKE: absorb after squeeze"),
        }
    }

    fn squeeze(&mut self, out: &mut [u8]) {
        if let Xof::Absorbing(h) = self {
            let reader = h.clone().finalize_xof();
            *self = Xof::Squeezing(reader);
        }
        if let Xof::Squeezing(r) = self {
            r.read(out);
        }
    }
}

/// SHAKE128 as an incremental XOF. Used by ML-KEM's matrix expansion, which
/// needs an unbounded stream per (i, j) cell.
#[derive(Clone)]
pub struct Shake128(Xof<168>);

impl Shake128 {
    /// Create a new SHAKE128 XOF.
    #[must_use]
    pub fn new() -> Self {
        Shake128(Xof::Absorbing(shake::Shake128::default()))
    }
    /// Absorb input.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    /// Squeeze arbitrary output; may be called repeatedly.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.0.squeeze(out);
    }
}

impl Default for Shake128 {
    fn default() -> Self {
        Self::new()
    }
}

/// SHAKE256 as an incremental XOF. Used by ML-KEM and ML-DSA.
#[derive(Clone)]
pub struct Shake256(Xof<136>);

impl Shake256 {
    /// Create a new SHAKE256 XOF.
    #[must_use]
    pub fn new() -> Self {
        Shake256(Xof::Absorbing(shake::Shake256::default()))
    }
    /// Absorb input.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    /// Squeeze arbitrary output; may be called repeatedly.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.0.squeeze(out);
    }
}

impl Default for Shake256 {
    fn default() -> Self {
        Self::new()
    }
}

/// One-shot SHAKE256 with a chosen output length.
#[must_use]
pub fn shake256(data: &[u8], out_len: usize) -> Vec<u8> {
    let mut x = Shake256::new();
    x.update(data);
    let mut out = alloc::vec![0u8; out_len];
    x.squeeze(&mut out);
    out
}

/// One-shot SHAKE256 over several parts.
#[must_use]
pub fn shake256_parts(parts: &[&[u8]], out_len: usize) -> Vec<u8> {
    let mut x = Shake256::new();
    for p in parts {
        x.update(p);
    }
    let mut out = alloc::vec![0u8; out_len];
    x.squeeze(&mut out);
    out
}

/// One-shot SHAKE128 with a chosen output length.
#[must_use]
pub fn shake128(data: &[u8], out_len: usize) -> Vec<u8> {
    let mut x = Shake128::new();
    x.update(data);
    let mut out = alloc::vec![0u8; out_len];
    x.squeeze(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha2::hex;

    #[test]
    fn sha3_published_vectors() {
        assert_eq!(
            hex(&sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            hex(&sha3_256(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            hex(&sha3_512(b"")),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
             15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
                .replace(['\n', ' '], "")
        );
        assert_eq!(
            hex(&sha3_512(b"abc")),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
             10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
                .replace(['\n', ' '], "")
        );
    }

    #[test]
    fn shake_published_vectors() {
        // SHAKE128("") first 32 bytes
        assert_eq!(
            hex(&shake128(b"", 32)),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
        // SHAKE256("") first 32 bytes
        assert_eq!(
            hex(&shake256(b"", 32)),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
    }

    #[test]
    fn xof_incremental_matches_oneshot() {
        let mut x = Shake128::new();
        x.update(b"void");
        let mut a = [0u8; 100];
        x.squeeze(&mut a[..40]);
        x.squeeze(&mut a[40..]);
        assert_eq!(&a[..], &shake128(b"void", 100)[..]);
    }

    #[test]
    fn absorb_across_block_boundary() {
        let data: Vec<u8> = (0u8..=255).cycle().take(500).collect();
        for split in [0usize, 1, 135, 136, 137, 167, 168, 169, 499] {
            let mut k = Shake256::new();
            k.update(&data[..split]);
            k.update(&data[split..]);
            let mut out = [0u8; 64];
            k.squeeze(&mut out);
            assert_eq!(&out[..], &shake256(&data, 64)[..], "split {split}");
        }
    }
}
