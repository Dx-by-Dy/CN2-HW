//! Режим 2: ретранслятор с расшифровкой. M поднимает защищённую сессию с A
//! (представляется сервером «B») и с B (представляется клиентом «A»), но ключом
//! Ed25519 M, а не их ключами. Записи приходят на M в открытом виде: их видно,
//! их можно поменять перед пересылкой. Если A или B уже знают настоящий ключ
//! собеседника, TOFU-проверка выведет «WARNING: the public key of ... has CHANGED».

use std::sync::Arc;

use common::handshake::{self, HandshakeContext};
use common::trust::{AcceptAnyKey, TrustVerifier};
use common::{Error, Identity, Incoming, SecureSession, SessionSender, Tuning};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use crate::edit::MessageCommand;
use crate::policy::{Policy, Way};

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

    relay_messages(client_session, server_session, config).await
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

async fn relay_messages(
    client: SecureSession,
    server: SecureSession,
    config: Arc<DecryptConfig>,
) -> Result<(), Error> {
    let SecureSession {
        sender: to_client,
        receiver: mut from_client,
        ..
    } = client;
    let SecureSession {
        sender: to_server,
        receiver: mut from_server,
        ..
    } = server;
    let gate = Arc::new(Mutex::new(()));

    let cfg_a = config.clone();
    let gate_a = gate.clone();
    let to_server_task = to_server.clone();
    let c2s = tokio::spawn(async move {
        let mut index = 0usize;
        loop {
            match from_client.receive().await {
                Ok(Incoming::Message(data)) => {
                    index += 1;
                    let data = data.to_vec();
                    let _g = gate_a.lock().await;
                    show(Way::ClientToServer, index, &data);
                    let command = cfg_a
                        .policy
                        .decide(
                            Way::ClientToServer,
                            index,
                            &prompt(Way::ClientToServer, index),
                            |_| Ok(()),
                        )
                        .await;
                    forward(&to_server_task, &data, &command).await;
                }
                Ok(Incoming::Closed) => {
                    println!("[decrypt] client closed the session");
                    to_server_task.close().await.ok();
                    return;
                }
                Err(Error::ConnectionClosed) => {
                    to_server_task.shutdown().await;
                    return;
                }
                Err(e) => {
                    println!("[decrypt] from client: {e}");
                    to_server_task.abort(&e.to_string()).await;
                    return;
                }
            }
        }
    });

    let cfg_b = config;
    let gate_b = gate;
    let to_client_task = to_client.clone();
    let s2c = tokio::spawn(async move {
        let mut index = 0usize;
        loop {
            match from_server.receive().await {
                Ok(Incoming::Message(data)) => {
                    index += 1;
                    let data = data.to_vec();
                    let _g = gate_b.lock().await;
                    show(Way::ServerToClient, index, &data);
                    let command = cfg_b
                        .policy
                        .decide(
                            Way::ServerToClient,
                            index,
                            &prompt(Way::ServerToClient, index),
                            |_| Ok(()),
                        )
                        .await;
                    forward(&to_client_task, &data, &command).await;
                }
                Ok(Incoming::Closed) => {
                    println!("[decrypt] server closed the session");
                    to_client_task.close().await.ok();
                    return;
                }
                Err(Error::ConnectionClosed) => {
                    to_client_task.shutdown().await;
                    return;
                }
                Err(e) => {
                    println!("[decrypt] from server: {e}");
                    to_client_task.abort(&e.to_string()).await;
                    return;
                }
            }
        }
    });
    let _ = tokio::join!(c2s, s2c);
    Ok(())
}

fn show(way: Way, index: usize, data: &[u8]) {
    println!(
        "\n[decrypt] #{index} {} ({}): {} bytes plaintext: {:?}",
        way.arrow(),
        way.short(),
        data.len(),
        String::from_utf8_lossy(data)
    );
    print!("{}", crate::dump::hexdump(data, 128));
}

fn prompt(way: Way, index: usize) -> String {
    format!(
        "    [decrypt {} #{index}] action (Enter=forward, ?=help):",
        way.short()
    )
}

async fn forward(sender: &SessionSender, data: &[u8], command: &MessageCommand) {
    let payload = command.apply(data);
    match command.copies {
        0 => println!("    dropped"),
        1 if command.is_pass() => println!("    forwarded"),
        1 => println!(
            "    forwarded (edited): {:?}",
            String::from_utf8_lossy(&payload)
        ),
        n => println!("    forwarded {n} times"),
    }
    for _ in 0..command.copies {
        if let Err(e) = sender.send(payload.clone()).await {
            println!("    send failed: {e}");
            return;
        }
    }
}
