//! Абстрактное криптографическое ядро: протокол знает только эти трейты,
//! конкретные алгоритмы подставляются через [`CipherSuite`].

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::Error;

/// Общий секрет, полученный при обмене ключами (затирается при удалении).
pub type SharedSecret = Zeroizing<Vec<u8>>;

/// Обмен ключами в форме «инициатор → ответчик → инициатор».
///
/// Подходит и для Диффи — Хеллмана (обе стороны шлют открытые доли),
/// и для KEM (инициатор шлёт ключ инкапсуляции, ответчик — шифртекст).
pub trait KeyExchange {
    fn name() -> String;

    /// Секрет инициатора, который он хранит до ответа.
    type InitiatorSecret: Send;

    /// Инициатор: создать секрет и долю для отправки ответчику.
    fn initiate() -> Result<(Self::InitiatorSecret, Vec<u8>), Error>;

    /// Ответчик: по доле инициатора получить свою долю и общий секрет.
    fn respond(initiator_share: &[u8]) -> Result<(Vec<u8>, SharedSecret), Error>;

    /// Инициатор: по доле ответчика получить общий секрет.
    fn complete(
        secret: Self::InitiatorSecret,
        responder_share: &[u8],
    ) -> Result<SharedSecret, Error>;
}

/// Электронная подпись. Открытый ключ и подпись передаются как байты.
pub trait SignatureScheme {
    const NAME: &'static str;
    const PUBLIC_KEY_LEN: usize;
    const SIGNATURE_LEN: usize;

    type SigningKey: Send + Sync;

    fn generate() -> Result<Self::SigningKey, Error>;
    fn public_key(key: &Self::SigningKey) -> Vec<u8>;
    fn sign(key: &Self::SigningKey, message: &[u8]) -> Vec<u8>;
    fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error>;

    fn encode_signing_key(key: &Self::SigningKey) -> Zeroizing<Vec<u8>>;
    fn decode_signing_key(bytes: &[u8]) -> Result<Self::SigningKey, Error>;
}

/// Симметричный шифр, сохраняющий длину (потоковый режим), с явным IV.
///
/// Ключ готовится один раз (`new_key`, расписание раундовых ключей),
/// шифрование выполняется на месте, без выделения памяти.
pub trait SymmetricCipher {
    const NAME: &'static str;
    const KEY_LEN: usize;

    /// Подготовленный ключ.
    type Key: Send + Sync;
    /// IV фиксированной длины, не меньше 8 байт (в него подмешивается номер записи).
    type Iv: AsRef<[u8]> + AsMut<[u8]> + Copy + Default + Send + Sync;

    fn new_key(key: &[u8]) -> Result<Self::Key, Error>;
    fn iv_from_slice(iv: &[u8]) -> Result<Self::Iv, Error> {
        let mut out = Self::Iv::default();
        if iv.len() != out.as_ref().len() {
            return Err(Error::Crypto(format!(
                "{} IV must be {} bytes",
                Self::NAME,
                out.as_ref().len()
            )));
        }
        out.as_mut().copy_from_slice(iv);
        Ok(out)
    }
    fn encrypt_in_place(key: &Self::Key, iv: &Self::Iv, data: &mut [u8]) -> Result<(), Error>;
    fn decrypt_in_place(key: &Self::Key, iv: &Self::Iv, data: &mut [u8]) -> Result<(), Error>;
}

/// Имитовставка (код аутентификации сообщения).
///
/// Ключ готовится один раз: для HMAC это состояние хеша после ipad/opad.
pub trait MacAlgorithm {
    const NAME: &'static str;
    const KEY_LEN: usize;
    const TAG_LEN: usize;

    /// Подготовленный ключ.
    type Key: Send + Sync;
    /// Имитовставка фиксированной длины `TAG_LEN`.
    type Tag: AsRef<[u8]>;

    fn new_key(key: &[u8]) -> Self::Key;

    /// Имитовставка от конкатенации `parts`.
    fn compute(key: &Self::Key, parts: &[&[u8]]) -> Self::Tag;

    /// Проверка за постоянное время.
    fn verify(key: &Self::Key, parts: &[&[u8]], tag: &[u8]) -> Result<(), Error> {
        let expected = Self::compute(key, parts);
        if bool::from(expected.as_ref().ct_eq(tag)) {
            Ok(())
        } else {
            Err(Error::BadMac)
        }
    }
}

/// Криптографическая хеш-функция (для хеша рукопожатия).
pub trait HashFunction {
    const NAME: &'static str;

    type Output: AsRef<[u8]> + Send + Sync;

    fn digest(parts: &[&[u8]]) -> Self::Output;
}

/// Функция выработки ключей из общего секрета.
pub trait KeyDerivation {
    const NAME: &'static str;

    fn derive(salt: &[u8], secret: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), Error>;
}

/// Набор алгоритмов, которым параметризованы рукопожатие и уровень записей.
pub trait CipherSuite: Send + Sync + 'static {
    const ID: super::SuiteId;

    type Kex: KeyExchange;
    type Sig: SignatureScheme;
    type Cipher: SymmetricCipher;
    type Mac: MacAlgorithm;
    type Hash: HashFunction;
    type Kdf: KeyDerivation;
}
