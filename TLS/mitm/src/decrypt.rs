//! Режим 2: ретранслятор с расшифровкой. M поднимает защищённую сессию с A
//! (представляется сервером «B») и с B (представляется клиентом «A»), но ключом
//! Ed25519 M, а не их ключами. Записи приходят на M в открытом виде: их видно,
//! их можно поменять перед пересылкой. Если A или B уже знают настоящий ключ
//! собеседника, TOFU-проверка выведет «WARNING: the public key of ... has CHANGED».

use std::sync::Arc;

use common::handshake::{self, HandshakeContext};
use common::trust::{AcceptAnyKey, TrustVerifier};
use common::{Error, Identity, Tuning};
use tokio::net::TcpStream;

use crate::edit::MessageCommand;
use crate::policy::Policy;

/// Параметры сеанса расшифровки.
pub struct DecryptConfig {
    pub identity: Identity,
    pub server_addr: String,
    /// Проверка ключа настоящего сервера (как у обычного клиента). Для своей
    /// стороны M принимает любой ключ, иначе клиент не смог бы подключиться.
    pub server_verifier: Arc<dyn TrustVerifier>,
    pub policy: Arc<Policy<MessageCommand>>,
}

pub async fn run_session(client: TcpStream, config: Arc<DecryptConfig>) -> Result<(), Error> {
    let client_addr = client
        .peer_addr()
        .map_or_else(|_| "?".into(), |a| a.to_string());
    println!("[decrypt] {client_addr} connected");

    // Сначала читаем ClientHello, чтобы узнать имя клиента и выбранный набор.
    let pending = handshake::receive_client_hello(client, Tuning::default()).await?;
    let client_name = pending.client_name().to_owned();
    let client_key = pending.client_key().to_vec();
    let suite = pending.suite();
    println!(
        "[decrypt] client claims to be '{client_name}', suite {}",
        suite.cli_name()
    );

    // Открываем свою сессию с настоящим сервером B, представляясь именем A.
    let to_server = TcpStream::connect(&config.server_addr).await.map_err(|e| {
        Error::Other(format!(
            "cannot connect to real server {}: {e}",
            config.server_addr
        ))
    })?;
    let as_client = config.identity.renamed(&client_name)?;
    let server_ctx = HandshakeContext {
        identity: &as_client,
        verifier: config.server_verifier.as_ref(),
        observer: &stage("decrypt c->B"),
        tuning: Tuning::default(),
    };
    let server_session = match handshake::connect(to_server, suite, &server_ctx).await {
        Ok(s) => s,
        Err(e) => {
            pending
                .reject(&format!("cannot reach real server: {e}"))
                .await;
            return Err(e);
        }
    };
    let server_name = server_session.info.peer_name.clone();
    println!("[decrypt] upstream session with '{server_name}' established");

    // Теперь завершаем рукопожатие с клиентом A, представляясь именем B.
    let as_server = config.identity.renamed(&server_name)?;
    let client_ctx = HandshakeContext {
        identity: &as_server,
        verifier: &AcceptAnyKey,
        observer: &stage("decrypt A->c"),
        tuning: Tuning::default(),
    };
    let client_session = pending.complete(&client_ctx).await?;
    println!(
        "[decrypt] downstream session with '{}' established; now relaying messages",
        client_session.info.peer_name
    );
    // Напоминаем: у M своя пара ключей, значит если собеседник знал ключ раньше —
    // в его журнале должно быть WARNING о смене ключа.
    println!(
        "    M's Ed25519 fingerprint presented to both sides: {}",
        config.identity.fingerprint()
    );
    println!(
        "    client's real key fingerprint: {}",
        common::trust::fingerprint(&client_key)
    );

    crate::plaintext::relay(
        client_session.into(),
        server_session.into(),
        config.policy.clone(),
    )
    .await
}

struct Stage(&'static str);

impl common::handshake::HandshakeObserver for Stage {
    fn stage(&self, message: &str) {
        println!("[{}] {message}", self.0);
    }
}

fn stage(tag: &'static str) -> Stage {
    Stage(tag)
}
