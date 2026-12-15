//! X25519 (RFC 7748), from `x25519-dalek`.
//!
//! Until D-045 this file held this project's own Curve25519 field arithmetic
//! and Montgomery ladder. It is now a wrapper over `x25519-dalek` (on
//! `curve25519-dalek`), the implementation Arti already builds into the app
//! for Tor's own key exchanges, behind the same functions.
//!
//! ## Contributory behaviour
//!
//! `x25519` returns `Err(Invalid)` when the computed shared secret is all
//! zero, which is what happens for the small-order input points. RFC 7748
//! makes this check optional; Void makes it mandatory, because the handshake
//! in `void-proto` binds identity to the shared secret and an all-zero secret
//! would let a peer force a known key. The check is here, not in the crate
//! underneath, so it cannot be lost by a change of library.

use crate::{CryptoError, Result};

/// Length of an X25519 public key or shared secret.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Length of an X25519 secret key.
pub const SECRET_KEY_LEN: usize = 32;

/// Clamp a scalar per RFC 7748 §5.
#[must_use]
pub fn clamp(mut s: [u8; 32]) -> [u8; 32] {
    s[0] &= 248;
    s[31] &= 127;
    s[31] |= 64;
    s
}

/// The X25519 function: scalar multiplication on Curve25519.
///
/// The scalar is clamped and the point's top bit ignored, as RFC 7748
/// requires. Returns `Err(Invalid)` if the result is the all-zero value,
/// which indicates a small-order (or otherwise degenerate) peer public key.
pub fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> Result<[u8; 32]> {
    let out = x25519_dalek::x25519(*scalar, *point);
    if crate::ct::is_zero(&out) {
        return Err(CryptoError::Invalid);
    }
    Ok(out)
}

/// Derive the public key for a secret key: `X25519(sk, 9)`.
#[must_use]
pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    // The basepoint has large order and a clamped scalar is never a multiple
    // of it, so this is never zero.
    x25519_dalek::x25519(*secret, x25519_dalek::X25519_BASEPOINT_BYTES)
}

/// An X25519 key pair.
#[derive(Clone)]
pub struct KeyPair {
    /// Secret scalar (unclamped as stored; clamped on use).
    pub secret: [u8; 32],
    /// Public key.
    pub public: [u8; 32],
}

impl KeyPair {
    /// Generate from the system CSPRNG.
    pub fn generate() -> Result<KeyPair> {
        let mut secret = [0u8; 32];
        crate::rand::fill(&mut secret)?;
        Ok(KeyPair::from_secret(secret))
    }

    /// Construct from an existing secret.
    #[must_use]
    pub fn from_secret(secret: [u8; 32]) -> KeyPair {
        let public = public_key(&secret);
        KeyPair { secret, public }
    }

    /// Diffie-Hellman with a peer's public key.
    pub fn dh(&self, peer: &[u8; 32]) -> Result<[u8; 32]> {
        x25519(&self.secret, peer)
    }
}

impl Drop for KeyPair {
    fn drop(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.secret);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha2::{hex, unhex};

    fn arr(s: &str) -> [u8; 32] {
        let v = unhex(s).unwrap();
        let mut a = [0u8; 32];
        a.copy_from_slice(&v);
        a
    }

    #[test]
    fn rfc7748_scalar_mult_vector_1() {
        let s = arr("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u = arr("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        assert_eq!(
            hex(&x25519(&s, &u).unwrap()),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );
    }

    #[test]
    fn rfc7748_scalar_mult_vector_2() {
        let s = arr("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let u = arr("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        assert_eq!(
            hex(&x25519(&s, &u).unwrap()),
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
        );
    }

    #[test]
    fn rfc7748_diffie_hellman() {
        let a_sk = arr("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let b_sk = arr("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        assert_eq!(
            hex(&public_key(&a_sk)),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(
            hex(&public_key(&b_sk)),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );
        let ab = x25519(&a_sk, &public_key(&b_sk)).unwrap();
        let ba = x25519(&b_sk, &public_key(&a_sk)).unwrap();
        assert_eq!(ab, ba);
        assert_eq!(
            hex(&ab),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
    }

    #[test]
    fn small_order_points_are_rejected() {
        // The canonical small-order inputs from the "May the Fourth" test set.
        let bad = [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ];
        let sk = [0x77u8; 32];
        for b in bad {
            assert!(
                x25519(&sk, &arr(b)).is_err(),
                "small-order point {b} must be rejected"
            );
        }
    }

    #[test]
    fn keypair_agreement() {
        let a = KeyPair::from_secret([1u8; 32]);
        let b = KeyPair::from_secret([2u8; 32]);
        assert_eq!(a.dh(&b.public).unwrap(), b.dh(&a.public).unwrap());
        let c = KeyPair::from_secret([3u8; 32]);
        assert_ne!(a.dh(&b.public).unwrap(), a.dh(&c.public).unwrap());
    }
}
