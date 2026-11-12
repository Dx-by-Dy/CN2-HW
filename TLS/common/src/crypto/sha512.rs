use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha512 as Sha512Impl};

use super::{HashFunction, KeyDerivation, MacAlgorithm};
use crate::Error;

/// SHA-512.
pub struct Sha512;

impl HashFunction for Sha512 {
    const NAME: &'static str = "SHA-512";

    type Output = [u8; 64];

    fn digest(parts: &[&[u8]]) -> [u8; 64] {
        let mut h = Sha512Impl::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().into()
    }
}

/// HMAC-SHA-512.
pub struct HmacSha512;

impl MacAlgorithm for HmacSha512 {
    const NAME: &'static str = "HMAC-SHA-512";
    const KEY_LEN: usize = 64;
    const TAG_LEN: usize = 64;

    type Key = Hmac<Sha512Impl>;
    type Tag = [u8; 64];

    fn new_key(key: &[u8]) -> Self::Key {
        <Hmac<Sha512Impl> as KeyInit>::new_from_slice(key).expect("HMAC accepts keys of any length")
    }

    fn compute(key: &Self::Key, parts: &[&[u8]]) -> [u8; 64] {
        // Копия состояния после ipad/opad: ключ не хешируется заново на каждую запись.
        let mut mac = key.clone();
        for p in parts {
            mac.update(p);
        }
        mac.finalize().into_bytes().into()
    }
}

/// HKDF-SHA-512 (RFC 5869).
pub struct HkdfSha512;

impl KeyDerivation for HkdfSha512 {
    const NAME: &'static str = "HKDF-SHA-512";

    fn derive(salt: &[u8], secret: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), Error> {
        Hkdf::<Sha512Impl>::new(Some(salt), secret)
            .expand(info, out)
            .map_err(|_| Error::Crypto("HKDF output too long".into()))
    }
}
