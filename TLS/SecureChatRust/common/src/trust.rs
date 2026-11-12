//! Доверие к открытым ключам собеседников (TOFU, как known_hosts в SSH).

use std::net::SocketAddr;
use std::sync::Mutex;

use crate::Error;
use crate::crypto::{HashFunction, Sha512};
use crate::known_peers::KnownPeers;

/// Отпечаток открытого ключа для сверки человеком.
pub fn fingerprint(public_key: &[u8]) -> String {
    let digest = Sha512::digest(&[public_key]);
    let hex: Vec<String> = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("SHA512:{}", hex.join(":"))
}

/// Кто предъявил ключ.
pub struct PeerIdentity<'a> {
    pub name: &'a str,
    pub algorithm: &'a str,
    pub public_key: &'a [u8],
    pub addr: SocketAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustOutcome {
    /// Ключ совпал с сохранённым.
    Known,
    /// Новый пользователь, ключ подтверждён и сохранён.
    NewTrusted,
    /// Ключ изменился, замена подтверждена.
    ChangeAccepted,
    /// Проверка не проводилась (тесты производительности).
    Unchecked,
}

impl TrustOutcome {
    pub fn describe(self) -> &'static str {
        match self {
            Self::Known => "public key matches the saved one",
            Self::NewTrusted => "new peer, public key trusted and saved",
            Self::ChangeAccepted => "CHANGED public key accepted and saved",
            Self::Unchecked => "public key accepted without verification",
        }
    }
}

/// Решение о доверии к ключу собеседника.
pub trait TrustVerifier: Sync {
    fn verify(&self, peer: &PeerIdentity<'_>) -> Result<TrustOutcome, Error>;
}

/// Вопрос пользователю «да/нет».
pub trait TrustPrompt: Sync {
    fn confirm(&self, question: &str) -> bool;
}

/// Проверка по файлу известных пользователей с ручным подтверждением.
pub struct KnownPeersVerifier<'p> {
    store: Mutex<KnownPeers>,
    prompt: &'p dyn TrustPrompt,
}

impl<'p> KnownPeersVerifier<'p> {
    pub fn new(store: KnownPeers, prompt: &'p dyn TrustPrompt) -> Self {
        Self {
            store: Mutex::new(store),
            prompt,
        }
    }
}

impl TrustVerifier for KnownPeersVerifier<'_> {
    fn verify(&self, peer: &PeerIdentity<'_>) -> Result<TrustOutcome, Error> {
        // Блокировку на время вопроса не держим: параллельные соединения не ждут.
        let saved = self
            .store
            .lock()
            .unwrap()
            .get(peer.name)
            .map(<[u8]>::to_vec);
        let new_fp = fingerprint(peer.public_key);
        let (question, outcome) = match saved {
            Some(key) if key == peer.public_key => return Ok(TrustOutcome::Known),
            Some(key) => (
                format!(
                    "WARNING: the public key of '{}' ({}) has CHANGED!\n  \
                     saved:     {}\n  presented: {new_fp}\n  \
                     Someone may be impersonating this user (man-in-the-middle attack).\n  \
                     Accept the new key and replace the saved one? [yes/no]",
                    peer.name,
                    peer.addr,
                    fingerprint(&key)
                ),
                TrustOutcome::ChangeAccepted,
            ),
            None => (
                format!(
                    "Unknown peer '{}' ({}) presented an {} key\n  \
                     fingerprint: {new_fp}\n  Trust this key? [yes/no]",
                    peer.name, peer.addr, peer.algorithm
                ),
                TrustOutcome::NewTrusted,
            ),
        };
        if !self.prompt.confirm(&question) {
            return Err(Error::Untrusted(peer.name.to_owned()));
        }
        self.store
            .lock()
            .unwrap()
            .insert(peer.name, peer.algorithm, peer.public_key)?;
        Ok(outcome)
    }
}

/// Принимает любой ключ (только для тестов производительности и посредника).
pub struct AcceptAnyKey;

impl TrustVerifier for AcceptAnyKey {
    fn verify(&self, _peer: &PeerIdentity<'_>) -> Result<TrustOutcome, Error> {
        Ok(TrustOutcome::Unchecked)
    }
}
