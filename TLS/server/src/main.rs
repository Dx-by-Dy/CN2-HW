//! Узел защищённого чата: принимает соединения многих клиентов и
//! по команде сам подключается к другим узлам как клиент.

mod commands;
mod node;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use common::console::{Console, default_known_peers, load_identity};
use common::crypto::SuiteId;
use common::trust::KnownPeersVerifier;
use common::{KnownPeers, Tuning};
use tls::Transport;
use tokio::net::TcpListener;

use node::Node;

#[derive(Parser)]
#[command(about = "SecureChat server: accepts many peers and can connect to other servers")]
struct Args {
    /// TCP port to listen on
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
    /// Default key exchange for outgoing connections: x25519, mlkem768, hybrid
    #[arg(long, default_value = "hybrid")]
    kex: SuiteId,
    /// Use TLS 1.3 (OpenSSL) instead of the SecureChat protocol, for incoming and
    /// outgoing connections; session secrets go to $SSLKEYLOGFILE if it is set
    #[arg(long)]
    tls: bool,
    /// Address to listen on
    #[arg(long, default_value = "0.0.0.0")]
    bind: String,
    /// Threads that seal or open one batch of records: 1 = all in the session's own thread;
    /// more speeds up a single heavy stream and also enlarges the write batch, read buffer
    /// and send queue (best: physical cores per side, see bench/README.md). SecureChat only
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u16).range(1..=256))]
    crypto_threads: u16,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let identity = match load_identity(&args.name, &args.key, args.password) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let known_path = args
        .known_peers
        .unwrap_or_else(|| default_known_peers(&args.key));
    let known = match KnownPeers::load(&known_path) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!("[*] Known peers file: {}", known_path.display());
    let transport = match Transport::new(args.tls, &identity) {
        Ok((transport, keylog)) => {
            println!("[*] Protocol: {}", transport.name());
            if let Some(path) = keylog {
                println!("[*] TLS session secrets are appended to {}", path.display());
            }
            transport
        }
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let listener = match TcpListener::bind((args.bind.as_str(), args.port)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Error: cannot listen on {}:{}: {e}", args.bind, args.port);
            return ExitCode::FAILURE;
        }
    };
    println!(
        "[*] Listening on {}",
        listener
            .local_addr()
            .map_or_else(|_| "?".into(), |a| a.to_string())
    );

    let (console, mut commands) = Console::start();
    let verifier = Arc::new(KnownPeersVerifier::new(known, Arc::new(console)));
    let tuning = Tuning::default().with_crypto_threads(args.crypto_threads.into());
    let node = Arc::new(Node::new(identity, transport, verifier, args.kex, tuning));

    let acceptor = node.clone();
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let node = acceptor.clone();
                    tokio::spawn(async move { node.run_incoming(stream).await });
                }
                Err(e) => println!("[*] Failed to accept a connection: {e}"),
            }
        }
    });

    println!("[*] Type /help for the list of commands");
    while let Some(line) = commands.recv().await {
        if !commands::execute(&node, &line).await {
            break;
        }
    }
    node.close_all().await;
    println!("[*] Bye");
    ExitCode::SUCCESS
}
