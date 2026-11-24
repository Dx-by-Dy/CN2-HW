//! Приложение-посредник M (задание 2).
//!
//! Режим 1 (`relay`): сырой ретранслятор. M слушает TCP, подключается к
//! настоящему серверу и прокачивает кадры в обе стороны, по каждому выводя
//! дамп и спрашивая, что с ним сделать. Для автоматических прогонов есть
//! правила `--rule WAY:N:COMMAND`.
//!
//! Режим 2 (`decrypt`): M поднимает свою защищённую сессию с каждой стороной,
//! представляясь её собеседником, но со своим ключом. Записи приходят на M
//! в открытом виде. Если собеседник уже знал настоящий ключ, TOFU-проверка
//! выведет предупреждение «WARNING: the public key of ... has CHANGED».
//!
//! Все проверки ведутся на loopback с ключами `alice`, `bob`, и ключом посредника
//! `mallory`. Файлы `.known` лежат там, где заданы ключами.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use common::KnownPeers;
use common::console::{Console, default_known_peers, load_identity};
use common::crypto::SuiteId;
use common::trust::KnownPeersVerifier;
use mitm::decrypt::DecryptConfig;
use mitm::edit::{FrameCommand, MessageCommand};
use mitm::policy::{Policy, Rule};
use mitm::relay::{RelayConfig, Wire};
use mitm::tls_decrypt::TlsDecryptConfig;
use tokio::net::{TcpListener, TcpStream};

#[derive(Parser)]
#[command(about = "SecureChat MitM (lab task 2)")]
struct Args {
    /// TCP port M listens on (clients connect here)
    #[arg(long)]
    port: u16,
    /// Real server address (M connects here as A)
    #[arg(long)]
    server: String,
    /// Address to listen on
    #[arg(long, default_value = "127.0.0.1")]
    bind: String,
    /// Apply rules only; without it, operator is asked for every frame/message
    #[arg(long)]
    auto: bool,
    /// Attack TLS 1.3 (OpenSSL) sessions instead of the SecureChat protocol:
    /// relay dumps TLS records; decrypt terminates TLS with each side
    #[arg(long)]
    tls: bool,
    #[command(subcommand)]
    mode: Mode,
}

#[derive(Subcommand)]
enum Mode {
    /// Mode 1: forward raw frames, dump and optionally edit them
    Relay {
        /// Hex bytes shown per frame (0 for the whole frame)
        #[arg(long, default_value_t = 64)]
        dump_limit: usize,
        /// Rule WAY:N:COMMAND (c2s:3:flip ct+1), repeatable
        #[arg(long = "rule")]
        rules: Vec<Rule<FrameCommand>>,
    },
    /// Mode 2: terminate the secure session with each side and relay plaintext
    Decrypt {
        /// M's own user name (announced to clients and servers)
        #[arg(short, long)]
        name: String,
        /// M's encrypted private key file
        #[arg(short, long)]
        key: PathBuf,
        /// M's password (default: $SECURECHAT_PASSWORD or interactive prompt)
        #[arg(short, long)]
        password: Option<String>,
        /// Known peers file M uses for the real server (default: <key>.known)
        #[arg(long)]
        known_peers: Option<PathBuf>,
        /// TLS only: name M presents to the real server (whom A is impersonated
        /// as). Required with --tls, since TLS 1.3 encrypts the client's name
        #[arg(long)]
        client_name: Option<String>,
        /// TLS only: key exchange group M offers the real server
        #[arg(long, default_value = "hybrid")]
        kex: SuiteId,
        /// Rule WAY:N:COMMAND (s2c:2:text pwned), repeatable
        #[arg(long = "rule")]
        rules: Vec<Rule<MessageCommand>>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<(), String> {
    let bind_addr = format!("{}:{}", args.bind, args.port);
    let listener = TcpListener::bind(&bind_addr)
        .await
        .map_err(|e| format!("cannot listen on {bind_addr}: {e}"))?;
    println!(
        "[M] Listening on {bind_addr}, forwarding to {}",
        args.server
    );

    match args.mode {
        Mode::Relay { dump_limit, rules } => {
            let (console, _commands) = Console::start();
            let policy = if args.auto {
                Policy::auto(rules)
            } else {
                Policy::interactive(rules, console)
            };
            let config = Arc::new(RelayConfig {
                server_addr: args.server,
                dump_limit,
                wire: if args.tls {
                    Wire::Tls
                } else {
                    Wire::SecureChat
                },
                policy: Arc::new(policy),
            });
            loop {
                let (stream, _) = listener
                    .accept()
                    .await
                    .map_err(|e| format!("accept: {e}"))?;
                let config = config.clone();
                tokio::spawn(async move {
                    if let Err(e) = mitm::relay::run_session(stream, config).await {
                        println!("[relay] session error: {e}");
                    }
                });
            }
        }
        Mode::Decrypt {
            name,
            key,
            password,
            known_peers,
            client_name,
            kex,
            rules,
        } => {
            let identity = load_identity(&name, &key, password)?;
            let known_path = known_peers.unwrap_or_else(|| default_known_peers(&key));
            let known = KnownPeers::load(&known_path).map_err(|e| e.to_string())?;
            println!("[M] Known peers file: {}", known_path.display());

            let (console, _commands) = Console::start();
            let server_verifier =
                Arc::new(KnownPeersVerifier::new(known, Arc::new(console.clone())));
            let policy = Arc::new(if args.auto {
                Policy::auto(rules)
            } else {
                Policy::interactive(rules, console)
            });

            if args.tls {
                let client_name = client_name
                    .ok_or("--client-name is required with --tls (TLS hides the client name)")?;
                let config = Arc::new(TlsDecryptConfig {
                    identity,
                    client_name,
                    suite: kex,
                    server_addr: args.server,
                    server_verifier,
                    policy,
                });
                accept_loop(listener, config, |stream, config| {
                    mitm::tls_decrypt::run_session(stream, config)
                })
                .await
            } else {
                let config = Arc::new(DecryptConfig {
                    identity,
                    server_addr: args.server,
                    server_verifier,
                    policy,
                });
                accept_loop(listener, config, |stream, config| {
                    mitm::decrypt::run_session(stream, config)
                })
                .await
            }
        }
    }
}

/// Принимать соединения от A и обрабатывать каждое в своей задаче.
async fn accept_loop<C, F, Fut>(
    listener: TcpListener,
    config: Arc<C>,
    handler: F,
) -> Result<(), String>
where
    C: Send + Sync + 'static,
    F: Fn(TcpStream, Arc<C>) -> Fut + Copy + Send + 'static,
    Fut: std::future::Future<Output = Result<(), common::Error>> + Send,
{
    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|e| format!("accept: {e}"))?;
        let config = config.clone();
        tokio::spawn(async move {
            if let Err(e) = handler(stream, config).await {
                println!("[decrypt] session error: {e}");
            }
        });
    }
}
