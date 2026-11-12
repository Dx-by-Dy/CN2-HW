//! Клиент защищённого чата: одно соединение с сервером.

use std::net::TcpStream;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;

use clap::Parser;
use common::console::{Console, default_known_peers, load_identity};
use common::crypto::SuiteId;
use common::handshake::{self, HandshakeContext};
use common::trust::KnownPeersVerifier;
use common::{Incoming, KnownPeers, SecureSession};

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
    /// Encrypted private key file (its public key is expected in <key>.pub)
    #[arg(short, long)]
    key: PathBuf,
    /// Password of the private key (default: $SECURECHAT_PASSWORD or interactive prompt)
    #[arg(short, long)]
    password: Option<String>,
    /// Known peers file (default: <key>.known)
    #[arg(long)]
    known_peers: Option<PathBuf>,
    /// Key exchange: x25519 (ECDH), mlkem768 (post-quantum), hybrid (both)
    #[arg(long, default_value = "hybrid")]
    kex: SuiteId,
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            println!("[!] {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Args) -> Result<(), String> {
    let identity = load_identity(&args.name, &args.key, args.password)?;
    let known_path = args
        .known_peers
        .unwrap_or_else(|| default_known_peers(&args.key));
    let known = KnownPeers::load(&known_path).map_err(|e| e.to_string())?;
    println!("[*] Known peers file: {}", known_path.display());

    let (console, commands) = Console::start();
    let verifier = KnownPeersVerifier::new(known, &console);

    let target = format!("{}:{}", args.host, args.port);
    println!("[{target}] Connecting ...");
    let stream =
        TcpStream::connect(&target).map_err(|e| format!("cannot connect to {target}: {e}"))?;
    println!("[{target}] TCP connection established, starting handshake");

    let observer = |m: &str| println!("[{target}] {m}");
    let ctx = HandshakeContext {
        identity: &identity,
        verifier: &verifier,
        observer: &observer,
    };
    let SecureSession {
        info,
        sender,
        mut receiver,
    } = handshake::connect(stream, args.kex, &ctx)
        .map_err(|e| format!("handshake failed, connection closed: {e}"))?;
    let tag = format!("{}@{}", info.peer_name, info.peer_addr);
    println!("[{tag}] Secure session established: {}", info.summary());
    println!("[*] Type messages to send them, /quit to close the session");

    let sender = Arc::new(Mutex::new(sender));
    let reader_sender = sender.clone();
    let name = info.peer_name.clone();
    thread::spawn(move || {
        let code = loop {
            match receiver.receive() {
                Ok(Incoming::Message(data)) => {
                    println!("[{name}] {}", String::from_utf8_lossy(&data))
                }
                Ok(Incoming::Closed) => {
                    reader_sender.lock().unwrap().shutdown();
                    println!("[{tag}] Peer closed the session");
                    break 0;
                }
                Err(e) => {
                    let mut s = reader_sender.lock().unwrap();
                    if s.is_closed() {
                        println!("[{tag}] Session closed");
                        break 0;
                    }
                    s.abort(&e.to_string());
                    println!("[{tag}] Error, connection closed: {e}");
                    break 1;
                }
            }
        };
        std::process::exit(code);
    });

    for line in commands {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line == "/quit" || line == "/exit" {
            break;
        }
        let mut s = sender.lock().unwrap();
        if let Err(e) = s.send(line.as_bytes()) {
            s.abort(&e.to_string());
            return Err(format!("sending failed, connection closed: {e}"));
        }
    }
    println!("[*] Closing the session");
    let result = sender.lock().unwrap().close();
    // Поток приёма завершит процесс, увидев закрытое соединение.
    thread::park();
    result.map_err(|e| e.to_string())
}
