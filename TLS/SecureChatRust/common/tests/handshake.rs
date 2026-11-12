use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::thread;

use common::crypto::SuiteId;
use common::frame::read_raw_frame;
use common::handshake::{self, HandshakeContext, Silent};
use common::trust::{AcceptAnyKey, KnownPeersVerifier, TrustPrompt};
use common::{Error, Identity, Incoming, KnownPeers, SecureSession};

fn ctx<'a>(
    identity: &'a Identity,
    verifier: &'a dyn common::trust::TrustVerifier,
) -> HandshakeContext<'a> {
    HandshakeContext {
        identity,
        verifier,
        observer: &Silent,
    }
}

/// Рукопожатие клиента и сервера через loopback; сервер запускается в потоке.
fn pair(
    suite: SuiteId,
    client: &Identity,
    server: &'static Identity,
) -> (Result<SecureSession, Error>, Result<SecureSession, Error>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        handshake::accept(stream, &ctx(server, &AcceptAnyKey))
    });
    let c = handshake::connect(
        TcpStream::connect(addr).unwrap(),
        suite,
        &ctx(client, &AcceptAnyKey),
    );
    (c, srv.join().unwrap())
}

fn leak(name: &str) -> &'static Identity {
    Box::leak(Box::new(Identity::generate(name).unwrap()))
}

#[test]
fn all_suites_exchange_messages() {
    let alice = Identity::generate("alice").unwrap();
    let bob = leak("bob");
    for suite in SuiteId::ALL {
        let (c, s) = pair(suite, &alice, bob);
        let (mut c, mut s) = (c.unwrap(), s.unwrap());
        assert_eq!(c.info.peer_name, "bob");
        assert_eq!(s.info.peer_name, "alice");
        assert_eq!(c.info.session_id, s.info.session_id);
        assert_eq!(c.info.session_id.len(), 64);
        assert_eq!(c.info.suite, suite);

        for i in 0..3 {
            let msg = format!("hello {i}");
            c.sender.send(msg.as_bytes()).unwrap();
            assert_eq!(
                s.receiver.receive().unwrap(),
                Incoming::Message(msg.into_bytes())
            );
        }
        s.sender.send(b"reply").unwrap();
        assert_eq!(
            c.receiver.receive().unwrap(),
            Incoming::Message(b"reply".to_vec())
        );
        let big = vec![0xabu8; 100_000];
        s.sender.send(&big).unwrap();
        assert_eq!(c.receiver.receive().unwrap(), Incoming::Message(big));

        c.sender.close().unwrap();
        assert_eq!(s.receiver.receive().unwrap(), Incoming::Closed);
    }
}

/// Прокси, портящий один байт в кадре номер `target` (кадры считаются в обе стороны).
fn tampering_proxy(
    server_addr: std::net::SocketAddr,
    target: usize,
    offset: usize,
) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        let (client, _) = listener.accept().unwrap();
        let server = TcpStream::connect(server_addr).unwrap();
        // Рукопожатие строго поочерёдное: ClientHello, ServerHello, Auth, Auth.
        let mut from = [client.try_clone().unwrap(), server.try_clone().unwrap()];
        let mut to = [server, client];
        for n in 0..4 {
            let side = n % 2;
            let Ok(mut frame) = read_raw_frame(&mut from[side]) else {
                return;
            };
            if n == target {
                let i = offset.min(frame.len() - 1);
                frame[i] ^= 0x01;
            }
            if std::io::Write::write_all(&mut to[side], &frame).is_err() {
                return;
            }
        }
    });
    addr
}

#[test]
fn tampering_with_any_handshake_message_breaks_the_connection() {
    let alice = Identity::generate("alice").unwrap();
    let bob = leak("bob");
    // Байт 5 — первый байт данных кадра, байт 40 — внутри ключа/записи, последний — MAC/доля.
    for target in 0..4 {
        for offset in [5, 40, usize::MAX] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let server_addr = listener.local_addr().unwrap();
            let srv = thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                handshake::accept(stream, &ctx(bob, &AcceptAnyKey))
            });
            let proxy = tampering_proxy(server_addr, target, offset);
            let c = handshake::connect(
                TcpStream::connect(proxy).unwrap(),
                SuiteId::X25519,
                &ctx(&alice, &AcceptAnyKey),
            );
            let s = srv.join().unwrap();
            assert!(
                c.is_err() || s.is_err(),
                "tampering frame {target} at {offset} was not detected"
            );
            // Сторона, завершившая рукопожатие последней, обязана заметить порчу.
            assert!(
                c.is_err(),
                "client accepted tampered frame {target} at {offset}"
            );
        }
    }
}

struct Answer(bool);

impl TrustPrompt for Answer {
    fn confirm(&self, _question: &str) -> bool {
        self.0
    }
}

fn temp_path(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("securechat-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(Identity::<common::crypto::Ed25519>::public_key_path(&path));
    path
}

#[test]
fn untrusted_key_is_rejected_and_trusted_key_is_saved() {
    let alice = Identity::generate("alice").unwrap();
    let bob = leak("bob");
    let known = temp_path("known_peers");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        for _ in 0..3 {
            let (stream, _) = listener.accept().unwrap();
            let _ = handshake::accept(stream, &ctx(bob, &AcceptAnyKey));
        }
    });

    let connect = |answer: bool| {
        let prompt = Answer(answer);
        let verifier = KnownPeersVerifier::new(KnownPeers::load(&known).unwrap(), &prompt);
        handshake::connect(
            TcpStream::connect(addr).unwrap(),
            SuiteId::X25519,
            &ctx(&alice, &verifier),
        )
    };
    assert!(matches!(connect(false), Err(Error::Untrusted(_))));
    assert!(connect(true).is_ok());
    // Ключ сохранён: вопрос не задаётся, ответ «нет» не мешает.
    assert!(connect(false).is_ok());
    srv.join().unwrap();

    let store = KnownPeers::load(&known).unwrap();
    assert_eq!(store.get("bob"), Some(bob.public_key()));
}

#[test]
fn key_file_roundtrip_and_wrong_password() {
    let path = temp_path("carol.key");
    let carol: Identity = Identity::generate("carol").unwrap();
    carol.save(&path, "secret").unwrap();
    assert!(
        carol.save(&path, "secret").is_err(),
        "existing key file must not be overwritten"
    );

    let loaded: Identity = Identity::load("carol", &path, "secret").unwrap();
    assert_eq!(loaded.public_key(), carol.public_key());
    assert!(matches!(
        Identity::<common::crypto::Ed25519>::load("carol", &path, "wrong"),
        Err(Error::KeyFile(_))
    ));
    assert!(matches!(
        Identity::<common::crypto::Ed25519>::load("dave", &path, "secret"),
        Err(Error::KeyFile(_))
    ));
}
