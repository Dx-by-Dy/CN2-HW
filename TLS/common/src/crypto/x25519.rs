use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroizing;

use super::{KeyExchange, SharedSecret};
use crate::Error;

/// Эфемерный Диффи — Хеллман на кривой Curve25519 (ECDH, RFC 7748).
pub struct X25519;

fn parse_public(share: &[u8]) -> Result<PublicKey, Error> {
    let bytes: [u8; 32] = share
        .try_into()
        .map_err(|_| Error::Crypto("X25519 share must be 32 bytes".into()))?;
    Ok(PublicKey::from(bytes))
}

fn checked(shared: x25519_dalek::SharedSecret) -> Result<SharedSecret, Error> {
    // Отбрасываем точки малого порядка: иначе секрет предсказуем.
    if !shared.was_contributory() {
        return Err(Error::Crypto(
            "X25519 produced a non-contributory secret".into(),
        ));
    }
    Ok(Zeroizing::new(shared.as_bytes().to_vec()))
}

impl KeyExchange for X25519 {
    fn name() -> String {
        "X25519".into()
    }

    type InitiatorSecret = EphemeralSecret;

    fn initiate() -> Result<(EphemeralSecret, Vec<u8>), Error> {
        let secret = EphemeralSecret::random();
        let public = PublicKey::from(&secret);
        Ok((secret, public.as_bytes().to_vec()))
    }

    fn respond(initiator_share: &[u8]) -> Result<(Vec<u8>, SharedSecret), Error> {
        let their = parse_public(initiator_share)?;
        let secret = EphemeralSecret::random();
        let public = PublicKey::from(&secret);
        let shared = checked(secret.diffie_hellman(&their))?;
        Ok((public.as_bytes().to_vec(), shared))
    }

    fn complete(secret: EphemeralSecret, responder_share: &[u8]) -> Result<SharedSecret, Error> {
        let their = parse_public(responder_share)?;
        checked(secret.diffie_hellman(&their))
    }
}
