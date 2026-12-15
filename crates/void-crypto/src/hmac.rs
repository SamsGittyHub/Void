//! HMAC-SHA-256 (RFC 2104) and HMAC-SHA-512, from RustCrypto's `hmac`.
//!
//! This project's own HMAC until D-045; now a wrapper over the `hmac` crate
//! Arti already builds into the app. The RFC 4231 vectors below still run.

use hmac::{KeyInit, Mac};

type HmacSha256 = hmac::Hmac<sha2::Sha256>;
type HmacSha512 = hmac::Hmac<sha2::Sha512>;

/// HMAC-SHA-256.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_sha256_parts(key, &[data])
}

/// HMAC-SHA-256 over several parts, avoiding an intermediate concatenation.
#[must_use]
pub fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    // HMAC accepts a key of any length; this cannot fail.
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// HMAC-SHA-512.
#[must_use]
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut mac = <HmacSha512 as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Constant-time HMAC verification. Always use this rather than comparing
/// tags with `==`.
#[must_use]
pub fn verify_sha256(key: &[u8], data: &[u8], tag: &[u8]) -> bool {
    crate::ct::eq(&hmac_sha256(key, data), tag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha2::hex;

    #[test]
    fn rfc4231_case_1() {
        let key = [0x0bu8; 20];
        assert_eq!(
            hex(&hmac_sha256(&key, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(&hmac_sha512(&key, b"Hi There")),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
             daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
                .replace(['\n', ' '], "")
        );
    }

    #[test]
    fn rfc4231_case_2() {
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn rfc4231_case_3_long_key() {
        let key = [0xaau8; 131];
        assert_eq!(
            hex(&hmac_sha256(
                &key,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn parts_matches_concatenated() {
        let k = b"key";
        assert_eq!(
            hmac_sha256_parts(k, &[b"foo", b"bar"]),
            hmac_sha256(k, b"foobar")
        );
    }

    #[test]
    fn verify_rejects_tampered_tag() {
        let k = b"key";
        let mut tag = hmac_sha256(k, b"msg");
        assert!(verify_sha256(k, b"msg", &tag));
        tag[0] ^= 1;
        assert!(!verify_sha256(k, b"msg", &tag));
        assert!(!verify_sha256(k, b"msg", &tag[..16]));
    }
}
