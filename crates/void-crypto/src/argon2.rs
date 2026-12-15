//! Argon2id (RFC 9106), from RustCrypto's `argon2`.
//!
//! Three call sites, from FR-STOR-01, FR-STOR-02 and FR-REC-02:
//!
//! 1. Deriving a database key from a passphrase (`SoftwareVault`; the apps
//!    use a hardware-held key instead and never run this).
//! 2. Checking the unlock and duress PINs (`PinVerifier`).
//! 3. Deriving the encrypted-export key from an export passphrase.
//!
//! The default parameters below follow RFC 9106's first recommended option
//! scaled for a phone: 64 MiB, 3 passes, 4 lanes. On a 2022-era device this is
//! roughly 100-200 ms, which is a tolerable unlock delay and a painful
//! per-guess cost for an offline attacker holding a seized device.
//!
//! ## Why this is no longer this project's own code (D-045)
//!
//! The Argon2id that was here produced non-standard output whenever a lane's
//! first segment was longer than two blocks — every real parameter set: in
//! the first quarter of the first pass, the reference implementation
//! generates the first block of pseudo-random addresses before the loop, and
//! this one did not, so blocks 2 to 127 of each lane were indexed from an
//! all-zero address block. RFC 9106's one test vector (32 KiB, four lanes)
//! has two-block segments and could not see it. Nothing shipped depended on
//! the output — no PIN, duress PIN or export had reached the app — and it was
//! replaced by the `argon2` crate rather than patched. The vectors at the
//! bottom of this file, from the reference implementation (`phc-winner-argon2`)
//! and at the sizes Void actually uses, are what would have caught it.

use alloc::vec;
use alloc::vec::Vec;

use crate::{CryptoError, Result};

/// Argon2id cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Memory cost in kibibytes.
    pub m_cost: u32,
    /// Number of passes.
    pub t_cost: u32,
    /// Degree of parallelism (lanes).
    pub lanes: u32,
    /// Output length in bytes.
    pub out_len: usize,
}

impl Params {
    /// Void's production defaults: 64 MiB, 3 passes, 4 lanes, 32-byte output.
    ///
    /// These are recorded in the storage header so that a future increase does
    /// not lock users out of an existing database.
    pub const DEFAULT: Params = Params {
        m_cost: 65536,
        t_cost: 3,
        lanes: 4,
        out_len: 32,
    };

    /// Higher-cost profile for the encrypted export (FR-REC-02), where the
    /// archive may sit in cloud storage indefinitely and the one-off delay is
    /// acceptable: 256 MiB, 4 passes.
    pub const EXPORT: Params = Params {
        m_cost: 262_144,
        t_cost: 4,
        lanes: 4,
        out_len: 32,
    };

    /// Deliberately weak parameters, for tests only.
    pub const TEST_ONLY_WEAK: Params = Params {
        m_cost: 64,
        t_cost: 1,
        lanes: 1,
        out_len: 32,
    };
}

/// Derive a key with Argon2id.
///
/// `secret` is RFC 9106's optional key K, `associated` its associated data X
/// (at most 32 bytes here, the `argon2` crate's limit). Returns `BadLength`
/// for parameters outside RFC 9106's allowed ranges — including memory below
/// eight blocks per lane — rather than silently adjusting them.
pub fn hash(
    password: &[u8],
    salt: &[u8],
    params: Params,
    secret: &[u8],
    associated: &[u8],
) -> Result<Vec<u8>> {
    if params.lanes == 0
        || params.t_cost == 0
        || salt.len() < 8
        || params.out_len < 4
        || params.m_cost < params.lanes.saturating_mul(8)
    {
        return Err(CryptoError::BadLength);
    }
    let mut builder = argon2::ParamsBuilder::new();
    builder
        .m_cost(params.m_cost)
        .t_cost(params.t_cost)
        .p_cost(params.lanes)
        .output_len(params.out_len);
    if !associated.is_empty() {
        let data = argon2::AssociatedData::new(associated).map_err(|_| CryptoError::BadLength)?;
        builder.data(data);
    }
    let built = builder.build().map_err(|_| CryptoError::BadLength)?;
    let context = if secret.is_empty() {
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, built)
    } else {
        argon2::Argon2::new_with_secret(
            secret,
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            built,
        )
        .map_err(|_| CryptoError::BadLength)?
    };
    let mut out = vec![0u8; params.out_len];
    context
        .hash_password_into(password, salt, &mut out)
        .map_err(|_| CryptoError::BadLength)?;
    Ok(out)
}

/// Convenience: derive a 32-byte key with Void's default parameters.
pub fn derive_key32(password: &[u8], salt: &[u8], params: Params) -> Result<[u8; 32]> {
    let v = hash(password, salt, params, &[], &[])?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&v[..32]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha2::hex;

    #[test]
    fn rfc9106_argon2id_test_vector() {
        // RFC 9106 §5.3: Argon2id, t=3, m=32, p=4, 32-byte tag.
        let password = [0x01u8; 32];
        let salt = [0x02u8; 16];
        let secret = [0x03u8; 8];
        let associated = [0x04u8; 12];
        let params = Params {
            m_cost: 32,
            t_cost: 3,
            lanes: 4,
            out_len: 32,
        };
        let out = hash(&password, &salt, params, &secret, &associated).unwrap();
        assert_eq!(
            hex(&out),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    /// Reference outputs at the sizes the bug lived at, from the reference
    /// implementation (`phc-winner-argon2`, Homebrew's `argon2` CLI 20190702):
    /// `printf <password> | argon2 <salt> -id -t T -k M -p P -l 32 -r`.
    /// The last two are phc-winner-argon2's own test vectors.
    /// (password, salt, passes, KiB, lanes, expected output)
    type Vector = (&'static [u8], &'static [u8], u32, u32, u32, &'static str);
    const REFERENCE: &[Vector] = &[
        (
            b"correct horse battery staple",
            b"void-salt-16bytes",
            1,
            1024,
            1,
            "06c991355f7d5e8215235a792ba1b399ba8c7c4f6d23b4f89d87d6b06326dfc8",
        ),
        (
            b"correct horse battery staple",
            b"void-salt-16bytes",
            2,
            4096,
            2,
            "5f4895b754dc75fd628a0921c077d59b7c46483b9d4e8ae3361386472b8a3aee",
        ),
        (
            b"correct horse battery staple",
            b"void-salt-16bytes",
            1,
            8192,
            3,
            "242f629985990ff1c751ff970311d66e27a0e3229da73ba10312dd48210bb276",
        ),
        (
            b"password",
            b"somesalt",
            2,
            256,
            2,
            "6d093c501fd5999645e0ea3bf620d7b8be7fd2db59c20d9fff9539da2bf57037",
        ),
        (
            b"password",
            b"somesalt",
            2,
            65536,
            1,
            "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7",
        ),
    ];

    #[test]
    fn matches_the_reference_implementation() {
        for &(password, salt, t_cost, m_cost, lanes, expected) in REFERENCE {
            let params = Params {
                m_cost,
                t_cost,
                lanes,
                out_len: 32,
            };
            let out = hash(password, salt, params, &[], &[]).unwrap();
            assert_eq!(hex(&out), expected, "t={t_cost} m={m_cost} p={lanes}");
        }
    }

    #[test]
    fn voids_own_parameters_match_the_reference_implementation() {
        // The two parameter sets Void ships, at full size: 64 MiB and 256 MiB.
        let pw = b"correct horse battery staple";
        let salt = b"void-salt-16bytes";
        assert_eq!(
            hex(&hash(pw, salt, Params::DEFAULT, &[], &[]).unwrap()),
            "0fc5f70a1494dd2aebe23b7b8c645a15f43dab0e523cd6e0bb42273a6294f7ad"
        );
        assert_eq!(
            hex(&hash(pw, salt, Params::EXPORT, &[], &[]).unwrap()),
            "f0035d5f1e041097d12279b672dba5a6ab98d0c72439f52a1d05255119e4430e"
        );
    }

    #[test]
    fn reference_vector_at_256_mib_one_lane() {
        // phc-winner-argon2's test vector at 2^18 KiB.
        let params = Params {
            m_cost: 262_144,
            t_cost: 2,
            lanes: 1,
            out_len: 32,
        };
        assert_eq!(
            hex(&hash(b"password", b"somesalt", params, &[], &[]).unwrap()),
            "78fe1ec91fb3aa5657d72e710854e4c3d9b9198c742f9616c2f085bed95b2e8c"
        );
    }

    #[test]
    fn too_little_memory_for_the_lanes_is_refused() {
        let p = Params {
            m_cost: 31,
            t_cost: 1,
            lanes: 4,
            out_len: 32,
        };
        assert!(hash(b"pw", b"saltsalt", p, &[], &[]).is_err());
    }

    #[test]
    fn distinct_inputs_give_distinct_keys() {
        let p = Params::TEST_ONLY_WEAK;
        let a = derive_key32(b"password", b"saltsaltsalt", p).unwrap();
        let b = derive_key32(b"passwore", b"saltsaltsalt", p).unwrap();
        let c = derive_key32(b"password", b"saltsaltsalu", p).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, c);
        // Deterministic for the same inputs.
        assert_eq!(a, derive_key32(b"password", b"saltsaltsalt", p).unwrap());
    }

    #[test]
    fn parameters_are_validated() {
        let p = Params {
            m_cost: 64,
            t_cost: 0,
            lanes: 1,
            out_len: 32,
        };
        assert!(hash(b"pw", b"saltsalt", p, &[], &[]).is_err());
        assert!(hash(b"pw", b"short", Params::TEST_ONLY_WEAK, &[], &[]).is_err());
    }

    #[test]
    fn cost_parameters_change_the_output() {
        let a = derive_key32(b"pw", b"saltsaltsalt", Params::TEST_ONLY_WEAK).unwrap();
        let b = derive_key32(
            b"pw",
            b"saltsaltsalt",
            Params {
                t_cost: 2,
                ..Params::TEST_ONLY_WEAK
            },
        )
        .unwrap();
        assert_ne!(a, b);
    }
}
