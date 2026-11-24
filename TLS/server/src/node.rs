use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use common::crypto::SuiteId;
use common::handshake::HandshakeContext;
use common::trust::TrustVerifier;
use common::{Identity, Incoming, SessionInfo, Tuning};
use tls::{ChatSender, ChatSession, Transport};
use tokio::net::TcpStream;

struct Peer {
    info: SessionInfo,
    sender: ChatSender,
}

/// Состояние узла: личность, протокол, проверка доверия и установленные сессии.
pub struct Node {
    identity: Identity,
    /// Протокол всех соединений узла: SecureChat или TLS.
    transport: Transport,
    verifier: Arc<dyn TrustVerifier>,
    default_suite: SuiteId,
    /// Параметры ввода-вывода всех сессий узла.
    tuning: Tuning,
    peers: Mutex<BTreeMap<String, Peer>>,
    /// Собеседник, которому уходят строки без команды.
    current: Mutex<Option<String>>,
}

impl Node {
    pub fn new(
        identity: Identity,
        transport: Transport,
        verifier: Arc<dyn TrustVerifier>,
        default_suite: SuiteId,
        tuning: Tuning,
    ) -> Self {
        Self {
            identity,
            transport,
            verifier,
            default_suite,
            tuning,
            peers: Mutex::default(),
            current: Mutex::default(),
        }
    }

    pub fn default_suite(&self) -> SuiteId {
        self.default_suite
    }

    pub async fn run_incoming(&self, stream: TcpStream) {
        let addr = peer_addr(&stream);
        println!("[{addr}] Incoming TCP connection, starting handshake");
        self.run(stream, addr, None).await;
    }

    /// Исходящее соединение в отдельной задаче.
    pub fn connect(self: &Arc<Self>, target: String, suite: SuiteId) {
        let node = self.clone();
        tokio::spawn(async move {
            println!("[{target}] Connecting ...");
            match TcpStream::connect(&target).await {
                Ok(stream) => {
                    let addr = peer_addr(&stream);
                    println!("[{addr}] TCP connection established, starting handshake");
                    node.run(stream, addr, Some(suite)).await;
                }
                Err(e) => println!("[{target}] Connection failed: {e}"),
            }
        });
    }

    async fn run(&self, stream: TcpStream, addr: String, outgoing: Option<SuiteId>) {
        let observer = |m: &str| println!("[{addr}] {m}");
        let ctx = HandshakeContext {
            identity: &self.identity,
            verifier: self.verifier.as_ref(),
            observer: &observer,
            tuning: self.tuning,
        };
        let result = match outgoing {
            Some(suite) => self.transport.connect(stream, suite, &ctx).await,
            None => self.transport.accept(stream, &ctx).await,
        };
        let ChatSession {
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

        if !self.register(&info, &sender) {
            println!("[{tag}] User '{name}' is already connected, closing the new connection");
            sender
                .abort(&format!("user '{name}' is already connected"))
                .await;
            return;
        }
        println!("[{tag}] Secure session established: {}", info.summary());

        loop {
            match receiver.receive().await {
                Ok(Incoming::Message(data)) => {
                    println!("[{name}] {}", String::from_utf8_lossy(data));
                }
                Ok(Incoming::Closed) => {
                    sender.shutdown().await;
                    println!("[{tag}] Peer closed the session");
                    break;
                }
                Err(e) => {
                    if sender.is_closed() {
                        println!("[{tag}] Session closed");
                    } else {
                        sender.abort(&e.to_string()).await;
                        println!("[{tag}] Error, connection closed: {e}");
                    }
                    break;
                }
            }
        }
        self.unregister(&info);
    }

    fn register(&self, info: &SessionInfo, sender: &ChatSender) -> bool {
        let mut peers = self.peers.lock().unwrap();
        if peers.contains_key(&info.peer_name) {
            return false;
        }
        let peer = Peer {
            info: info.clone(),
            sender: sender.clone(),
        };
        peers.insert(info.peer_name.clone(), peer);
        true
    }

    fn unregister(&self, info: &SessionInfo) {
        let name = info.peer_name.as_str();
        let mut peers = self.peers.lock().unwrap();
        if peers
            .get(name)
            .is_some_and(|p| p.info.session_id == info.session_id)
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

    /// Клон отправителя: блокировку таблицы не держим во время ожидания.
    fn sender(&self, name: &str) -> Result<ChatSender, String> {
        self.peers
            .lock()
            .unwrap()
            .get(name)
            .map(|p| p.sender.clone())
            .ok_or_else(|| format!("peer '{name}' is not connected"))
    }

    pub async fn send(&self, name: &str, text: &str) -> Result<(), String> {
        let sender = self.sender(name)?;
        sender
            .send(text.as_bytes())
            .await
            .map_err(|e| format!("sending to '{name}' failed: {e}"))
    }

    pub async fn close(&self, name: &str) -> Result<(), String> {
        let sender = self.sender(name)?;
        println!("[{name}] Closing the session");
        sender
            .close()
            .await
            .map_err(|e| format!("closing '{name}': {e}"))
    }

    pub async fn close_all(&self) {
        let names: Vec<String> = self.peers.lock().unwrap().keys().cloned().collect();
        for name in names {
            let _ = self.close(&name).await;
        }
    }
}

fn peer_addr(stream: &TcpStream) -> String {
    stream
        .peer_addr()
        .map_or_else(|_| "unknown".into(), |a: SocketAddr| a.to_string())
}
