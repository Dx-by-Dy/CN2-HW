use aes::Aes256;
use ctr::cipher::{InnerIvInit, KeyInit, StreamCipher};

use super::SymmetricCipher;
use crate::Error;

/// AES-256 в режиме счётчика: старшие 8 байт IV — nonce, младшие 8 — счётчик блоков.
///
/// 64-битный счётчик не переносится в nonce, поэтому потоки ключа записей
/// с разными номерами (номер подмешан в старшие байты IV) не пересекаются.
pub struct Aes256Ctr;

type Ctr = ctr::Ctr64BE<Aes256>;

fn apply(key: &Aes256, iv: &[u8; 16], data: &mut [u8]) -> Result<(), Error> {
    // Копия подготовленного ключа дешевле повторного расписания раундовых ключей.
    let mut cipher = Ctr::from_core(ctr::CtrCore::inner_iv_init(key.clone(), iv.into()));
    cipher
        .try_apply_keystream(data)
        .map_err(|_| Error::Crypto("AES-256-CTR: keystream exhausted".into()))
}

impl SymmetricCipher for Aes256Ctr {
    const NAME: &'static str = "AES-256-CTR";
    const KEY_LEN: usize = 32;

    type Key = Aes256;
    type Iv = [u8; 16];

    fn new_key(key: &[u8]) -> Result<Aes256, Error> {
        Aes256::new_from_slice(key)
            .map_err(|_| Error::Crypto("AES-256 key must be 32 bytes".into()))
    }

    // Встраивается: в CTR шифрование и расшифровка — один код, без встраивания
    // компоновщик склеивает их, и в профиле отправка выглядит как `decrypt`.
    #[inline]
    fn encrypt_in_place(key: &Aes256, iv: &[u8; 16], data: &mut [u8]) -> Result<(), Error> {
        apply(key, iv, data)
    }

    // Встраивается: в CTR шифрование и расшифровка — один код, без встраивания
    // компоновщик склеивает их, и в профиле отправка выглядит как `decrypt`.
    #[inline]
    fn decrypt_in_place(key: &Aes256, iv: &[u8; 16], data: &mut [u8]) -> Result<(), Error> {
        apply(key, iv, data)
    }
}
