//! Доверие к открытым ключам собеседников (TOFU, как known_hosts в SSH).

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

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

/// Упакованная future: трейты доверия должны оставаться объектно-безопасными.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Решение о доверии к ключу собеседника.
pub trait TrustVerifier: Send + Sync {
    fn verify<'a>(&'a self, peer: PeerIdentity<'a>) -> BoxFuture<'a, Result<TrustOutcome, Error>>;
}

/// Вопрос пользователю «да/нет»; ожидание ответа не блокирует рабочие потоки.
pub trait TrustPrompt: Send + Sync {
    fn confirm(&self, question: String) -> BoxFuture<'_, bool>;
}

/// Проверка по файлу известных пользователей с ручным подтверждением.
pub struct KnownPeersVerifier {
    store: Mutex<KnownPeers>,
    prompt: Arc<dyn TrustPrompt>,
}

impl KnownPeersVerifier {
    pub fn new(store: KnownPeers, prompt: Arc<dyn TrustPrompt>) -> Self {
        Self {
            store: Mutex::new(store),
            prompt,
        }
    }

    /// Вопрос пользователю, если ключ неизвестен или изменился.
    fn question(&self, peer: &PeerIdentity<'_>) -> Option<(String, TrustOutcome)> {
        let saved = self
            .store
            .lock()
            .unwrap()
            .get(peer.name)
            .map(<[u8]>::to_vec);
        let new_fp = fingerprint(peer.public_key);
        match saved {
            Some(key) if key == peer.public_key => None,
            Some(key) => Some((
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
            )),
            None => Some((
                format!(
                    "Unknown peer '{}' ({}) presented an {} key\n  \
                     fingerprint: {new_fp}\n  Trust this key? [yes/no]",
                    peer.name, peer.addr, peer.algorithm
                ),
                TrustOutcome::NewTrusted,
            )),
        }
    }
}

impl TrustVerifier for KnownPeersVerifier {
    fn verify<'a>(&'a self, peer: PeerIdentity<'a>) -> BoxFuture<'a, Result<TrustOutcome, Error>> {
        Box::pin(async move {
            // Блокировку на время вопроса не держим: параллельные соединения не ждут.
            let Some((question, outcome)) = self.question(&peer) else {
                return Ok(TrustOutcome::Known);
            };
            if !self.prompt.confirm(question).await {
                return Err(Error::Untrusted(peer.name.to_owned()));
            }
            self.store
                .lock()
                .unwrap()
                .insert(peer.name, peer.algorithm, peer.public_key)?;
            Ok(outcome)
        })
    }
}

/// Принимает любой ключ (только для тестов производительности и посредника).
pub struct AcceptAnyKey;

impl TrustVerifier for AcceptAnyKey {
    fn verify<'a>(&'a self, _peer: PeerIdentity<'a>) -> BoxFuture<'a, Result<TrustOutcome, Error>> {
        Box::pin(async { Ok(TrustOutcome::Unchecked) })
    }
}
