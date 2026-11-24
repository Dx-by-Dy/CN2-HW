//! Клиент защищённого чата: одно соединение с сервером.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use common::console::{Console, default_known_peers, load_identity};
use common::crypto::SuiteId;
use common::handshake::HandshakeContext;
use common::trust::KnownPeersVerifier;
use common::{Incoming, KnownPeers, Tuning};
use tls::{ChatSession, Transport};
use tokio::net::TcpStream;

/// Сколько ждать, пока сервер закроет соединение после нашего Close.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Parser)]
#[command(about = "SecureChat client: connects to one server")]
struct Args {
    /// Server IP address or host name
    host: String,
    /// Server TCP port
    port: u16,
    /// User name
    #[arg(short, long)]
    name: String,
    /// Encrypted private key file: SecureChat format (public key in <key>.pub)
    /// or PKCS#8 PEM (certificate in <key>.crt)
    #[arg(short, long)]
    key: PathBuf,
    /// Password of the private key (default: $SECURECHAT_PASSWORD or interactive prompt)
    #[arg(short, long)]
    password: Option<String>,
    /// Known peers file (default: <key>.known)
    #[arg(long)]
    known_peers: Option<PathBuf>,
    /// Key exchange: x25519 (ECDH), mlkem768 (post-quantum), hybrid (both);
    /// with --tls these are the TLS groups x25519, MLKEM768, X25519MLKEM768
    #[arg(long, default_value = "hybrid")]
    kex: SuiteId,
    /// Use TLS 1.3 (OpenSSL) instead of the SecureChat protocol;
    /// session secrets go to $SSLKEYLOGFILE if it is set (for Wireshark)
    #[arg(long)]
    tls: bool,
    /// Threads that seal or open one batch of records: 1 = all in the session's own thread;
    /// more speeds up a single heavy stream and also enlarges the write batch, read buffer
    /// and send queue (best: physical cores per side, see bench/README.md). SecureChat only
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u16).range(1..=256))]
    crypto_threads: u16,
}

// Одна сессия, важна задержка: однопоточный рантайм быстрее на круге на 11 %
// (без межпоточных пробуждений), см. bench/README.md, «Настройка параметров».
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            println!("[!] {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<(), String> {
    let identity = load_identity(&args.name, &args.key, args.password)?;
    let known_path = args
        .known_peers
        .unwrap_or_else(|| default_known_peers(&args.key));
    let known = KnownPeers::load(&known_path).map_err(|e| e.to_string())?;
    println!("[*] Known peers file: {}", known_path.display());

    let (transport, keylog) = Transport::new(args.tls, &identity).map_err(|e| e.to_string())?;
    println!("[*] Protocol: {}", transport.name());
    if let Some(path) = keylog {
        println!("[*] TLS session secrets are appended to {}", path.display());
    }

    let (console, mut commands) = Console::start();
    let verifier = KnownPeersVerifier::new(known, Arc::new(console));

    let target = format!("{}:{}", args.host, args.port);
    println!("[{target}] Connecting ...");
    let stream = TcpStream::connect(&target)
        .await
        .map_err(|e| format!("cannot connect to {target}: {e}"))?;
    println!("[{target}] TCP connection established, starting handshake");

    let observer = |m: &str| println!("[{target}] {m}");
    let ctx = HandshakeContext {
        identity: &identity,
        verifier: &verifier,
        observer: &observer,
        tuning: Tuning::default().with_crypto_threads(args.crypto_threads.into()),
    };
    let ChatSession {
        info,
        sender,
        mut receiver,
    } = transport
        .connect(stream, args.kex, &ctx)
        .await
        .map_err(|e| format!("handshake failed, connection closed: {e}"))?;
    let tag = format!("{}@{}", info.peer_name, info.peer_addr);
    println!("[{tag}] Secure session established: {}", info.summary());
    println!("[*] Type messages to send them, /quit to close the session");

    // Приём в отдельной задаче; её завершение означает конец сессии.
    let reader_sender = sender.clone();
    let name = info.peer_name.clone();
    let reader_tag = tag.clone();
    let mut reader = tokio::spawn(async move {
        loop {
            match receiver.receive().await {
                Ok(Incoming::Message(data)) => {
                    println!("[{name}] {}", String::from_utf8_lossy(data));
                }
                Ok(Incoming::Closed) => {
                    reader_sender.shutdown().await;
                    println!("[{reader_tag}] Peer closed the session");
                    return Ok(());
                }
                Err(_) if reader_sender.is_closed() => {
                    println!("[{reader_tag}] Session closed");
                    return Ok(());
                }
                Err(e) => {
                    reader_sender.abort(&e.to_string()).await;
                    return Err(format!("[{reader_tag}] Error, connection closed: {e}"));
                }
            }
        }
    });

    loop {
        tokio::select! {
            ended = &mut reader => return ended.map_err(|e| e.to_string())?,
            line = commands.recv() => {
                let Some(line) = line else { break };
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                if line == "/quit" || line == "/exit" {
                    break;
                }
                if let Err(e) = sender.send(line.as_bytes()).await {
                    return Err(format!("sending failed: {e}"));
                }
            }
        }
    }

    println!("[*] Closing the session");
    let closed = sender.close().await.map_err(|e| e.to_string());
    match tokio::time::timeout(CLOSE_TIMEOUT, reader).await {
        Ok(ended) => ended.map_err(|e| e.to_string())??,
        Err(_) => println!("[{tag}] Peer did not close the connection, giving up"),
    }
    closed
}
