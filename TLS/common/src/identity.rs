//! Личность пользователя: имя и пара ключей подписи.
//!
//! Как личность хранится на диске, решает формат файлов ключей
//! (см. [`crate::keystore`]); здесь только сами ключи.

use openssl::x509::X509;
use zeroize::Zeroizing;

use crate::Error;
use crate::crypto::{Ed25519, SignatureScheme};
use crate::hello::validate_name;
use crate::trust::fingerprint;

pub struct Identity<Sig: SignatureScheme = Ed25519> {
    name: String,
    signing_key: Sig::SigningKey,
    public_key: Vec<u8>,
    /// Сертификат X.509 из хранилища, если формат его хранит (`pem`).
    certificate: Option<X509>,
}

impl<Sig: SignatureScheme> Identity<Sig> {
    pub fn generate(name: &str) -> Result<Self, Error> {
        Self::from_signing_key(name, Sig::generate()?)
    }

    pub(crate) fn from_signing_key(
        name: &str,
        signing_key: Sig::SigningKey,
    ) -> Result<Self, Error> {
        validate_name(name)?;
        let public_key = Sig::public_key(&signing_key);
        Ok(Self {
            name: name.to_owned(),
            signing_key,
            public_key,
            certificate: None,
        })
    }

    pub(crate) fn with_certificate(mut self, certificate: X509) -> Self {
        self.certificate = Some(certificate);
        self
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub fn fingerprint(&self) -> String {
        fingerprint(&self.public_key)
    }

    /// Сертификат, загруженный вместе с ключом (только формат `pem`).
    pub fn certificate(&self) -> Option<&X509> {
        self.certificate.as_ref()
    }

    /// Закрытый ключ в байтах: нужен форматам хранения и стеку TLS.
    pub(crate) fn secret_key(&self) -> Zeroizing<Vec<u8>> {
        Sig::encode_signing_key(&self.signing_key)
    }

    /// Та же пара ключей под другим именем. Нужна посреднику, который
    /// представляется каждой стороне её собеседником, но со своим ключом.
    /// Сертификат с прежним именем не переносится.
    pub fn renamed(&self, name: &str) -> Result<Self, Error> {
        Self::from_signing_key(name, Sig::decode_signing_key(&self.secret_key())?)
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        Sig::sign(&self.signing_key, message)
    }
}
