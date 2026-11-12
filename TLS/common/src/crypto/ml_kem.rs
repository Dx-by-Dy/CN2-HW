use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit};
use ml_kem::{MlKem768 as Params, ml_kem_768};
use zeroize::Zeroizing;

use super::{KeyExchange, SharedSecret};
use crate::Error;

/// Постквантовый KEM ML-KEM-768 (FIPS 203).
///
/// Инициатор шлёт ключ инкапсуляции, ответчик — шифртекст с общим секретом.
pub struct MlKem768;

impl KeyExchange for MlKem768 {
    fn name() -> String {
        "ML-KEM-768".into()
    }

    type InitiatorSecret = ml_kem_768::DecapsulationKey;

    fn initiate() -> Result<(Self::InitiatorSecret, Vec<u8>), Error> {
        let (dk, ek) = Params::generate_keypair();
        Ok((dk, ek.to_bytes().to_vec()))
    }

    fn respond(initiator_share: &[u8]) -> Result<(Vec<u8>, SharedSecret), Error> {
        let ek = ml_kem_768::EncapsulationKey::new_from_slice(initiator_share)
            .map_err(|_| Error::Crypto("invalid ML-KEM-768 encapsulation key".into()))?;
        let (ct, shared) = ek.encapsulate();
        Ok((ct.to_vec(), Zeroizing::new(shared.to_vec())))
    }

    fn complete(
        secret: Self::InitiatorSecret,
        responder_share: &[u8],
    ) -> Result<SharedSecret, Error> {
        let shared = secret
            .decapsulate_slice(responder_share)
            .map_err(|_| Error::Crypto("ML-KEM-768 ciphertext has wrong length".into()))?;
        Ok(Zeroizing::new(shared.to_vec()))
    }
}
