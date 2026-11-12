//! Узел защищённого чата: принимает соединения многих клиентов и
//! по команде сам подключается к другим узлам как клиент.

mod commands;
mod node;

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;

use clap::Parser;
use common::KnownPeers;
use common::console::{Console, default_known_peers, load_identity};
use common::crypto::SuiteId;
use common::trust::KnownPeersVerifier;

use node::Node;

#[derive(Parser)]
#[command(about = "SecureChat server: accepts many peers and can connect to other servers")]
struct Args {
    /// TCP port to listen on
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
    /// Default key exchange for outgoing connections: x25519, mlkem768, hybrid
    #[arg(long, default_value = "hybrid")]
    kex: SuiteId,
    /// Address to listen on
    #[arg(long, default_value = "0.0.0.0")]
    bind: String,
}

fn main() -> ExitCode {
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

    let listener = match TcpListener::bind((args.bind.as_str(), args.port)) {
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

    let (console, commands) = Console::start();
    // Узел живёт до конца процесса и разделяется всеми потоками.
    let console: &'static Console = Box::leak(Box::new(console));
    let verifier = Box::leak(Box::new(KnownPeersVerifier::new(known, console)));
    let node: &'static Node = Box::leak(Box::new(Node::new(identity, verifier, args.kex)));

    thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    thread::spawn(move || node.run_incoming(stream));
                }
                Err(e) => println!("[*] Failed to accept a connection: {e}"),
            }
        }
    });

    println!("[*] Type /help for the list of commands");
    for line in commands {
        if !commands::execute(node, &line) {
            break;
        }
    }
    node.close_all();
    println!("[*] Bye");
    ExitCode::SUCCESS
}
