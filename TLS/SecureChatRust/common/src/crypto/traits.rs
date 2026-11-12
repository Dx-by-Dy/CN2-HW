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

/// Симметричный шифр с явным вектором инициализации.
pub trait SymmetricCipher {
    const NAME: &'static str;
    const KEY_LEN: usize;
    /// Длина IV; не меньше 8 байт (в IV подмешивается 64-битный номер записи).
    const IV_LEN: usize;

    fn encrypt(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error>;
    fn decrypt(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error>;
}

/// Имитовставка (код аутентификации сообщения).
pub trait MacAlgorithm {
    const NAME: &'static str;
    const KEY_LEN: usize;
    const TAG_LEN: usize;

    /// Имитовставка от конкатенации `parts`.
    fn compute(key: &[u8], parts: &[&[u8]]) -> Vec<u8>;

    /// Проверка за постоянное время.
    fn verify(key: &[u8], parts: &[&[u8]], tag: &[u8]) -> Result<(), Error> {
        let expected = Self::compute(key, parts);
        if expected.len() == tag.len() && bool::from(expected.ct_eq(tag)) {
            Ok(())
        } else {
            Err(Error::BadMac)
        }
    }
}

/// Криптографическая хеш-функция (для хеша протокола рукопожатия).
pub trait HashFunction {
    const NAME: &'static str;
    const OUTPUT_LEN: usize;

    fn digest(parts: &[&[u8]]) -> Vec<u8>;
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
