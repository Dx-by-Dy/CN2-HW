//! Общая подготовка: пользователи, доверие, пара сессий через loopback.

use std::path::PathBuf;
use std::sync::Arc;

use common::crypto::{Ed25519, SignatureScheme, fill_random};
use common::handshake::{HandshakeContext, Silent};
use common::trust::{BoxFuture, KnownPeersVerifier, TrustPrompt};
use common::{Identity, KnownPeers, Tuning};

/// Участники замеров. Ключи создаются в памяти: Argon2 из файла ключа —
/// разовая стоимость запуска, а не соединения.
pub struct Peers {
    pub client: Identity,
    pub server: Identity,
    /// Проверка доверия по файлу известных пользователей, ключи уже сохранены
    /// (путь «известный пользователь, ключ совпал», как при повторных соединениях).
    pub client_trust: KnownPeersVerifier,
    pub server_trust: KnownPeersVerifier,
    _dir: TempDir,
}

/// На вопрос о доверии отвечаем «нет»: в замерах его быть не должно.
struct NoPrompt;

impl TrustPrompt for NoPrompt {
    fn confirm(&self, question: String) -> BoxFuture<'_, bool> {
        eprintln!("unexpected trust question in benchmark: {question}");
        Box::pin(async { false })
    }
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn verifier(path: PathBuf, peer: &Identity) -> KnownPeersVerifier {
    let mut store = KnownPeers::load(&path).expect("known peers file");
    store
        .insert(peer.name(), Ed25519::NAME, peer.public_key())
        .expect("save known peer");
    KnownPeersVerifier::new(store, Arc::new(NoPrompt))
}

impl Default for Peers {
    fn default() -> Self {
        Self::new()
    }
}

impl Peers {
    pub fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("securechat-bench-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let client = Identity::generate("bench-client").expect("client key");
        let server = Identity::generate("bench-server").expect("server key");
        let client_trust = verifier(dir.join("client.known"), &server);
        let server_trust = verifier(dir.join("server.known"), &client);
        Self {
            client,
            server,
            client_trust,
            server_trust,
            _dir: TempDir(dir),
        }
    }

    pub fn client_ctx(&self, tuning: Tuning) -> HandshakeContext<'_> {
        HandshakeContext {
            identity: &self.client,
            verifier: &self.client_trust,
            observer: &Silent,
            tuning,
        }
    }

    pub fn server_ctx(&self, tuning: Tuning) -> HandshakeContext<'_> {
        HandshakeContext {
            identity: &self.server,
            verifier: &self.server_trust,
            observer: &Silent,
            tuning,
        }
    }
}

/// Набор случайных сообщений заданной длины (генерация не входит в замер).
pub fn random_messages(size: usize, count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|_| {
            let mut m = vec![0u8; size];
            fill_random(&mut m).expect("random");
            m
        })
        .collect()
}
