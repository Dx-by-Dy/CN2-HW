use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};

use super::SymmetricCipher;
use crate::Error;

/// AES-256 в режиме счётчика: старшие 8 байт IV — nonce, младшие 8 — счётчик блоков.
///
/// 64-битный счётчик не переносится в nonce, поэтому потоки ключа записей
/// с разными номерами (номер подмешан в старшие байты IV) не пересекаются.
pub struct Aes256Ctr;

type Ctr = ctr::Ctr64BE<Aes256>;

fn apply(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
    let mut cipher = Ctr::new_from_slices(key, iv)
        .map_err(|_| Error::Crypto("AES-256-CTR: bad key or IV length".into()))?;
    let mut out = data.to_vec();
    cipher
        .try_apply_keystream(&mut out)
        .map_err(|_| Error::Crypto("AES-256-CTR: keystream exhausted".into()))?;
    Ok(out)
}

impl SymmetricCipher for Aes256Ctr {
    const NAME: &'static str = "AES-256-CTR";
    const KEY_LEN: usize = 32;
    const IV_LEN: usize = 16;

    fn encrypt(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        apply(key, iv, plaintext)
    }

    fn decrypt(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        apply(key, iv, ciphertext)
    }
}
