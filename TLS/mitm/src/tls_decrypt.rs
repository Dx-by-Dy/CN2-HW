//! Режим 2 поверх TLS 1.3. M завершает TLS-канал с каждой стороной своим
//! ключом Ed25519, представляясь ей её собеседником. Записи приходят на M в
//! открытом виде.
//!
//! Отличие от собственного протокола. Там имя клиента лежит в открытом
//! ClientHello, и M читает его, прежде чем решить, кем представиться. В TLS 1.3
//! сертификаты (а значит, и имена) передаются **зашифрованными** после
//! ServerHello, поэтому M не может подсмотреть имя клиента на проводе. Имя,
//! которым M представляется серверу, задаётся флагом `--client-name`; имя
//! сервера M узнаёт из его сертификата в рукопожатии и им же представляется
//! клиенту. Порядок обратный обычному: M сначала завершает рукопожатие с
//! сервером B (чтобы узнать его имя), и только потом — с клиентом A.

use std::sync::Arc;

use common::crypto::SuiteId;
use common::handshake::HandshakeContext;
use common::trust::{AcceptAnyKey, TrustVerifier};
use common::{Error, Identity, Tuning};
use tls::Transport;
use tokio::net::TcpStream;

/// Параметры сеанса расшифровки поверх TLS.
pub struct TlsDecryptConfig {
    /// Ключ посредника; переименовывается под каждую сторону.
    pub identity: Identity,
    /// Имя, которым M представляется настоящему серверу (кем притворяется A).
    pub client_name: String,
    /// Группа обмена ключами, которую M предлагает серверу.
    pub suite: SuiteId,
    pub server_addr: String,
    /// Проверка ключа настоящего сервера (как у обычного клиента).
    pub server_verifier: Arc<dyn TrustVerifier>,
    pub policy: Arc<crate::policy::Policy<crate::edit::MessageCommand>>,
}

pub async fn run_session(client: TcpStream, config: Arc<TlsDecryptConfig>) -> Result<(), Error> {
    let client_addr = client
        .peer_addr()
        .map_or_else(|_| "?".into(), |a| a.to_string());
    println!("[decrypt] {client_addr} connected");

    // Сначала поднимаем сессию с настоящим сервером B, представляясь именем,
    // заданным флагом (кем притворяется клиент A).
    let as_client = config.identity.renamed(&config.client_name)?;
    let (up, _keylog) = Transport::new(true, &as_client)?;
    let to_server = TcpStream::connect(&config.server_addr).await.map_err(|e| {
        Error::Other(format!(
            "cannot connect to real server {}: {e}",
            config.server_addr
        ))
    })?;
    let observe_up = |m: &str| println!("[decrypt c->B] {m}");
    let server_ctx = HandshakeContext {
        identity: &as_client,
        verifier: config.server_verifier.as_ref(),
        observer: &observe_up,
        tuning: Tuning::default(),
    };
    let server_session = up.connect(to_server, config.suite, &server_ctx).await?;
    let server_name = server_session.info.peer_name.clone();
    println!("[decrypt] upstream TLS session with '{server_name}' established");

    // Теперь завершаем рукопожатие с клиентом A, представляясь именем сервера.
    let as_server = config.identity.renamed(&server_name)?;
    let (down, _keylog) = Transport::new(true, &as_server)?;
    let observe_down = |m: &str| println!("[decrypt A->c] {m}");
    let client_ctx = HandshakeContext {
        identity: &as_server,
        verifier: &AcceptAnyKey,
        observer: &observe_down,
        tuning: Tuning::default(),
    };
    let client_session = down.accept(client, &client_ctx).await?;
    println!(
        "[decrypt] downstream TLS session with '{}' established; now relaying messages",
        client_session.info.peer_name
    );
    // У M свой ключ: если сторона уже знала настоящий ключ собеседника, в её
    // журнале должно быть WARNING о смене ключа.
    println!(
        "    M's Ed25519 fingerprint presented to both sides: {}",
        config.identity.fingerprint()
    );

    crate::plaintext::relay(client_session, server_session, config.policy.clone()).await
}
