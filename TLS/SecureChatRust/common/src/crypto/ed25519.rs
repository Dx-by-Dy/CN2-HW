use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use super::{SignatureScheme, random_bytes};
use crate::Error;

/// Подпись Ed25519 (RFC 8032), проверка в строгом режиме.
pub struct Ed25519;

impl SignatureScheme for Ed25519 {
    const NAME: &'static str = "Ed25519";
    const PUBLIC_KEY_LEN: usize = 32;
    const SIGNATURE_LEN: usize = 64;

    type SigningKey = SigningKey;

    fn generate() -> Result<SigningKey, Error> {
        let seed = Zeroizing::new(random_bytes::<32>()?);
        Ok(SigningKey::from_bytes(&seed))
    }

    fn public_key(key: &SigningKey) -> Vec<u8> {
        key.verifying_key().to_bytes().to_vec()
    }

    fn sign(key: &SigningKey, message: &[u8]) -> Vec<u8> {
        use ed25519_dalek::Signer;
        key.sign(message).to_bytes().to_vec()
    }

    fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
        let public: &[u8; 32] = public_key
            .try_into()
            .map_err(|_| Error::Crypto("Ed25519 public key must be 32 bytes".into()))?;
        let key = VerifyingKey::from_bytes(public)
            .map_err(|_| Error::Crypto("invalid Ed25519 public key".into()))?;
        let signature = Signature::from_slice(signature).map_err(|_| Error::BadSignature)?;
        key.verify_strict(message, &signature)
            .map_err(|_| Error::BadSignature)
    }

    fn encode_signing_key(key: &SigningKey) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(key.to_bytes().to_vec())
    }

    fn decode_signing_key(bytes: &[u8]) -> Result<SigningKey, Error> {
        let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
            bytes
                .try_into()
                .map_err(|_| Error::Crypto("Ed25519 secret key must be 32 bytes".into()))?,
        );
        Ok(SigningKey::from_bytes(&seed))
    }
}
