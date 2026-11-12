use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use common::crypto::SuiteId;
use common::handshake::{self, HandshakeContext};
use common::trust::TrustVerifier;
use common::{Identity, Incoming, MessageSender, SecureSession, SessionInfo};

type SharedSender = Arc<Mutex<Box<dyn MessageSender>>>;

struct Peer {
    info: SessionInfo,
    sender: SharedSender,
}

/// Состояние узла: личность, проверка доверия и установленные сессии.
pub struct Node {
    identity: Identity,
    verifier: &'static dyn TrustVerifier,
    default_suite: SuiteId,
    peers: Mutex<BTreeMap<String, Peer>>,
    /// Собеседник, которому уходят строки без команды.
    current: Mutex<Option<String>>,
}

impl Node {
    pub fn new(
        identity: Identity,
        verifier: &'static dyn TrustVerifier,
        default_suite: SuiteId,
    ) -> Self {
        Self {
            identity,
            verifier,
            default_suite,
            peers: Mutex::default(),
            current: Mutex::default(),
        }
    }

    pub fn default_suite(&self) -> SuiteId {
        self.default_suite
    }

    pub fn run_incoming(&'static self, stream: TcpStream) {
        let addr = peer_addr(&stream);
        println!("[{addr}] Incoming TCP connection, starting handshake");
        self.run(stream, addr, None);
    }

    /// Исходящее соединение в отдельном потоке.
    pub fn connect(&'static self, target: String, suite: SuiteId) {
        thread::spawn(move || {
            println!("[{target}] Connecting ...");
            match TcpStream::connect(&target) {
                Ok(stream) => {
                    let addr = peer_addr(&stream);
                    println!("[{addr}] TCP connection established, starting handshake");
                    self.run(stream, addr, Some(suite));
                }
                Err(e) => println!("[{target}] Connection failed: {e}"),
            }
        });
    }

    fn run(&self, stream: TcpStream, addr: String, outgoing: Option<SuiteId>) {
        let observer = |m: &str| println!("[{addr}] {m}");
        let ctx = HandshakeContext {
            identity: &self.identity,
            verifier: self.verifier,
            observer: &observer,
        };
        let result = match outgoing {
            Some(suite) => handshake::connect(stream, suite, &ctx),
            None => handshake::accept(stream, &ctx),
        };
        let SecureSession {
            info,
            sender,
            mut receiver,
        } = match result {
            Ok(s) => s,
            Err(e) => {
                println!("[{addr}] Handshake failed, connection closed: {e}");
                return;
            }
        };
        let name = info.peer_name.clone();
        let tag = format!("{name}@{}", info.peer_addr);
        let sender: SharedSender = Arc::new(Mutex::new(sender));

        if !self.register(&info, &sender) {
            println!("[{tag}] User '{name}' is already connected, closing the new connection");
            sender
                .lock()
                .unwrap()
                .abort(&format!("user '{name}' is already connected"));
            return;
        }
        println!("[{tag}] Secure session established: {}", info.summary());

        loop {
            match receiver.receive() {
                Ok(Incoming::Message(data)) => {
                    println!("[{name}] {}", String::from_utf8_lossy(&data));
                }
                Ok(Incoming::Closed) => {
                    sender.lock().unwrap().shutdown();
                    println!("[{tag}] Peer closed the session");
                    break;
                }
                Err(e) => {
                    let mut s = sender.lock().unwrap();
                    if s.is_closed() {
                        println!("[{tag}] Session closed");
                    } else {
                        s.abort(&e.to_string());
                        println!("[{tag}] Error, connection closed: {e}");
                    }
                    break;
                }
            }
        }
        self.unregister(&name, &sender);
    }

    fn register(&self, info: &SessionInfo, sender: &SharedSender) -> bool {
        let mut peers = self.peers.lock().unwrap();
        if peers.contains_key(&info.peer_name) {
            return false;
        }
        peers.insert(
            info.peer_name.clone(),
            Peer {
                info: info.clone(),
                sender: sender.clone(),
            },
        );
        true
    }

    fn unregister(&self, name: &str, sender: &SharedSender) {
        let mut peers = self.peers.lock().unwrap();
        if peers
            .get(name)
            .is_some_and(|p| Arc::ptr_eq(&p.sender, sender))
        {
            peers.remove(name);
        }
        let mut current = self.current.lock().unwrap();
        if current.as_deref() == Some(name) {
            *current = None;
        }
    }

    pub fn list(&self) -> Vec<SessionInfo> {
        self.peers
            .lock()
            .unwrap()
            .values()
            .map(|p| p.info.clone())
            .collect()
    }

    pub fn set_current(&self, name: &str) -> Result<(), String> {
        self.sender(name)?;
        *self.current.lock().unwrap() = Some(name.to_owned());
        Ok(())
    }

    /// Получатель строки без команды: выбранный собеседник или единственный.
    pub fn default_target(&self) -> Result<String, String> {
        if let Some(name) = self.current.lock().unwrap().clone() {
            return Ok(name);
        }
        let peers = self.peers.lock().unwrap();
        match peers.len() {
            0 => Err("no connected peers".into()),
            1 => Ok(peers.keys().next().unwrap().clone()),
            _ => Err(
                "several peers are connected: choose one with /use <name> or use /to <name> <text>"
                    .into(),
            ),
        }
    }

    fn sender(&self, name: &str) -> Result<SharedSender, String> {
        self.peers
            .lock()
            .unwrap()
            .get(name)
            .map(|p| p.sender.clone())
            .ok_or_else(|| format!("peer '{name}' is not connected"))
    }

    pub fn send(&self, name: &str, text: &str) -> Result<(), String> {
        let sender = self.sender(name)?;
        let mut sender = sender.lock().unwrap();
        sender.send(text.as_bytes()).map_err(|e| {
            sender.abort(&e.to_string());
            format!("sending to '{name}' failed, connection closed: {e}")
        })
    }

    pub fn close(&self, name: &str) -> Result<(), String> {
        let sender = self.sender(name)?;
        println!("[{name}] Closing the session");
        let result = sender.lock().unwrap().close();
        result.map_err(|e| format!("closing '{name}': {e}"))
    }

    pub fn close_all(&self) {
        let names: Vec<String> = self.peers.lock().unwrap().keys().cloned().collect();
        for name in names {
            let _ = self.close(&name);
        }
    }
}

fn peer_addr(stream: &TcpStream) -> String {
    stream
        .peer_addr()
        .map_or_else(|_| "unknown".into(), |a: SocketAddr| a.to_string())
}
