//! Ed25519 signatures (RFC 8032), from `ed25519-dalek`.
//!
//! Used for the classical half of Void's hybrid identity (FR-ID-01). The
//! post-quantum half is ML-DSA-87; `void-proto::identity` requires **both**
//! signatures to verify, so a break of either primitive alone does not forge
//! an identity.
//!
//! Until D-045 this was this project's own Edwards-curve arithmetic. It is
//! now `ed25519-dalek`, the implementation Arti already builds into the app
//! for Tor's own signatures, behind the same functions.
//!
//! ## Verification semantics
//!
//! Verification is cofactorless (the re-derived `R` is compared, encoded,
//! with the supplied one) and rejects a scalar `s` that is not canonically
//! reduced mod L. That is `ed25519-dalek`'s `verify` — not `verify_strict`,
//! which also refuses small-order keys — and it is what this file did before
//! the swap, so a signature that verified before verifies now and the other
//! way round. Void never relies on signature uniqueness or on strict
//! "ZIP-215"-style batch equivalence, so the known divergences between
//! verifier definitions do not affect any Void security property — see
//! `docs/PROTOCOL.md#signature-semantics`.

use ed25519_dalek::{Signer, Verifier};

use crate::Result;

/// Length of an Ed25519 public key.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Length of an Ed25519 secret seed.
pub const SECRET_KEY_LEN: usize = 32;
/// Length of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;

/// An Ed25519 signing key (the 32-byte seed plus the derived material).
#[derive(Clone)]
pub struct SigningKey {
    seed: [u8; 32],
    inner: ed25519_dalek::SigningKey,
    /// The corresponding public key.
    pub public: [u8; 32],
}

impl SigningKey {
    /// Derive a signing key from a 32-byte seed.
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> SigningKey {
        let inner = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public = inner.verifying_key().to_bytes();
        SigningKey {
            seed,
            inner,
            public,
        }
    }

    /// Generate a fresh key from system entropy.
    pub fn generate() -> Result<SigningKey> {
        Ok(SigningKey::from_seed(crate::rand::bytes32()?))
    }

    /// The 32-byte seed. Handle as top secret; this is the identity.
    #[must_use]
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// Sign a message. Deterministic, per RFC 8032.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.inner.sign(message).to_bytes()
    }
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        // `ed25519_dalek::SigningKey` wipes itself (its `zeroize` feature).
        crate::zeroize::Zeroize::zeroize(&mut self.seed);
    }
}

/// Verify an Ed25519 signature.
#[must_use]
pub fn verify(public: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(public) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(signature);
    key.verify(message, &signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha2::{hex, unhex};

    /// The group order L, little-endian 64-bit limbs.
    const L: [u64; 4] = [
        0x5812631a5cf5d3ed,
        0x14def9dea2f79cd6,
        0x0000000000000000,
        0x1000000000000000,
    ];

    fn arr32(s: &str) -> [u8; 32] {
        let v = unhex(s).unwrap();
        let mut a = [0u8; 32];
        a.copy_from_slice(&v);
        a
    }

    #[test]
    fn rfc8032_test_vector_1_empty_message() {
        let seed = arr32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let sk = SigningKey::from_seed(seed);
        assert_eq!(
            hex(&sk.public),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let sig = sk.sign(b"");
        assert_eq!(
            hex(&sig),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
                .replace(['\n', ' '], "")
        );
        assert!(verify(&sk.public, b"", &sig));
    }

    #[test]
    fn rfc8032_test_vector_2_one_byte() {
        let seed = arr32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let sk = SigningKey::from_seed(seed);
        assert_eq!(
            hex(&sk.public),
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
        );
        let sig = sk.sign(&[0x72]);
        assert_eq!(
            hex(&sig),
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
                .replace(['\n', ' '], "")
        );
        assert!(verify(&sk.public, &[0x72], &sig));
    }

    #[test]
    fn rfc8032_test_vector_3_two_bytes() {
        let seed = arr32("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
        let sk = SigningKey::from_seed(seed);
        assert_eq!(
            hex(&sk.public),
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
        );
        let sig = sk.sign(&[0xaf, 0x82]);
        assert_eq!(
            hex(&sig),
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
                .replace(['\n', ' '], "")
        );
        assert!(verify(&sk.public, &[0xaf, 0x82], &sig));
    }

    #[test]
    fn rejects_tampering() {
        let sk = SigningKey::from_seed([42u8; 32]);
        let msg = b"transfer authority";
        let sig = sk.sign(msg);
        assert!(verify(&sk.public, msg, &sig));

        // Wrong message.
        assert!(!verify(&sk.public, b"transfer authorityx", &sig));
        // Wrong key.
        let other = SigningKey::from_seed([43u8; 32]);
        assert!(!verify(&other.public, msg, &sig));
        // Every single-bit flip in the signature.
        for i in 0..64 {
            for bit in [1u8, 0x80] {
                let mut bad = sig;
                bad[i] ^= bit;
                assert!(!verify(&sk.public, msg, &bad), "sig byte {i} bit {bit:#x}");
            }
        }
    }

    #[test]
    fn rejects_non_canonical_s() {
        let sk = SigningKey::from_seed([7u8; 32]);
        let sig = sk.sign(b"m");
        // s + L is a different encoding of the same scalar; it must not verify.
        let mut s = [0u8; 32];
        s.copy_from_slice(&sig[32..]);
        let mut carry = 0u64;
        let mut s_plus_l = [0u8; 32];
        for i in 0..4 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&s[8 * i..8 * i + 8]);
            let (t, c1) = u64::from_le_bytes(b).overflowing_add(L[i]);
            let (t2, c2) = t.overflowing_add(carry);
            carry = (c1 as u64) | (c2 as u64);
            s_plus_l[8 * i..8 * i + 8].copy_from_slice(&t2.to_le_bytes());
        }
        let mut bad = sig;
        bad[32..].copy_from_slice(&s_plus_l);
        assert!(!verify(&sk.public, b"m", &bad));
    }
}
