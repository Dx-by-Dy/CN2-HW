use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

use common::crypto::SuiteId;
use common::frame::read_raw_frame;
use common::handshake::{self, HandshakeContext, Silent};
use common::trust::{AcceptAnyKey, BoxFuture, KnownPeersVerifier, TrustPrompt, TrustVerifier};
use common::{Error, Identity, Incoming, KnownPeers, SecureSession, Tuning};

fn ctx<'a>(identity: &'a Identity, verifier: &'a dyn TrustVerifier) -> HandshakeContext<'a> {
    HandshakeContext {
        identity,
        verifier,
        observer: &Silent,
        tuning: Tuning::default(),
    }
}

fn leak(name: &str) -> &'static Identity {
    Box::leak(Box::new(Identity::generate(name).unwrap()))
}

/// Сервер, принимающий одно соединение в отдельной задаче.
async fn serve_once(
    identity: &'static Identity,
) -> (
    SocketAddr,
    tokio::task::JoinHandle<Result<SecureSession, Error>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        handshake::accept(stream, &ctx(identity, &AcceptAnyKey)).await
    });
    (addr, srv)
}

async fn pair(
    suite: SuiteId,
    client: &Identity,
    server: &'static Identity,
) -> (SecureSession, SecureSession) {
    let (addr, srv) = serve_once(server).await;
    let c = handshake::connect(
        TcpStream::connect(addr).await.unwrap(),
        suite,
        &ctx(client, &AcceptAnyKey),
    )
    .await;
    (c.unwrap(), srv.await.unwrap().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_suites_exchange_messages() {
    let alice = Identity::generate("alice").unwrap();
    let bob = leak("bob");
    for suite in SuiteId::ALL {
        let (mut c, mut s) = pair(suite, &alice, bob).await;
        assert_eq!(c.info.peer_name, "bob");
        assert_eq!(s.info.peer_name, "alice");
        assert_eq!(c.info.session_id, s.info.session_id);
        assert_eq!(c.info.suite, suite);

        for i in 0..3 {
            let msg = format!("hello {i}");
            c.sender.send(msg.as_bytes()).await.unwrap();
            assert_eq!(
                s.receiver.receive().await.unwrap(),
                Incoming::Message(msg.as_bytes())
            );
        }
        s.sender.send(&b"reply"[..]).await.unwrap();
        assert_eq!(
            c.receiver.receive().await.unwrap(),
            Incoming::Message(&b"reply"[..])
        );
        let big = vec![0xabu8; 100_000];
        s.sender.send(big.clone()).await.unwrap();
        assert_eq!(
            c.receiver.receive().await.unwrap(),
            Incoming::Message(&big[..])
        );

        c.sender.close().await.unwrap();
        assert!(c.sender.is_closed());
        assert!(c.sender.send(&b"late"[..]).await.is_err());
        assert_eq!(s.receiver.receive().await.unwrap(), Incoming::Closed);
    }
}

/// Поток сообщений из нескольких клонов отправителя собирается в пакеты;
/// все записи должны дойти, а сообщения одного клона — по порядку.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batched_stream_from_cloned_senders_arrives_intact() {
    let alice = Identity::generate("alice").unwrap();
    let bob = leak("bob");
    let (c, mut s) = pair(SuiteId::X25519, &alice, bob).await;
    const PER_SENDER: u32 = 5_000;

    let mut tasks = Vec::new();
    for id in 0..4u8 {
        let sender = c.sender.clone();
        tasks.push(tokio::spawn(async move {
            for n in 0..PER_SENDER {
                let mut msg = vec![id; 1024];
                msg[1..5].copy_from_slice(&n.to_be_bytes());
                sender.send(msg).await.unwrap();
            }
        }));
    }
    let mut next = [0u32; 4];
    for _ in 0..4 * PER_SENDER {
        let Incoming::Message(msg) = s.receiver.receive().await.unwrap() else {
            panic!("unexpected close");
        };
        let id = msg[0] as usize;
        assert_eq!(msg.len(), 1024);
        assert_eq!(u32::from_be_bytes(msg[1..5].try_into().unwrap()), next[id]);
        next[id] += 1;
    }
    for t in tasks {
        t.await.unwrap();
    }
    c.sender.close().await.unwrap();
    assert_eq!(s.receiver.receive().await.unwrap(), Incoming::Closed);
}

/// Прокси, портящий один байт в кадре номер `target` (кадры считаются в обе стороны).
async fn tampering_proxy(server_addr: SocketAddr, target: usize, offset: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let server = TcpStream::connect(server_addr).await.unwrap();
        let (mut cr, mut cw) = client.into_split();
        let (mut sr, mut sw) = server.into_split();
        // Рукопожатие строго поочерёдное: ClientHello, ServerHello, Auth, Auth.
        for n in 0..4 {
            let frame = if n % 2 == 0 {
                read_raw_frame(&mut cr).await
            } else {
                read_raw_frame(&mut sr).await
            };
            let Ok(mut frame) = frame else { return };
            if n == target {
                let i = offset.min(frame.len() - 1);
                frame[i] ^= 0x01;
            }
            let to = if n % 2 == 0 { &mut sw } else { &mut cw };
            if to.write_all(&frame).await.is_err() {
                return;
            }
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tampering_with_any_handshake_message_breaks_the_connection() {
    let alice = Identity::generate("alice").unwrap();
    let bob = leak("bob");
    // Байт 5 — первый байт данных кадра, байт 40 — внутри ключа/записи, последний — MAC/доля.
    for target in 0..4 {
        for offset in [5, 40, usize::MAX] {
            let (server_addr, srv) = serve_once(bob).await;
            let proxy = tampering_proxy(server_addr, target, offset).await;
            let c = handshake::connect(
                TcpStream::connect(proxy).await.unwrap(),
                SuiteId::X25519,
                &ctx(&alice, &AcceptAnyKey),
            )
            .await;
            let _ = srv.await.unwrap();
            // Клиент завершает рукопожатие последним и обязан заметить любую порчу.
            assert!(
                c.is_err(),
                "client accepted tampered frame {target} at {offset}"
            );
        }
    }
}

struct Answer(bool);

impl TrustPrompt for Answer {
    fn confirm(&self, _question: String) -> BoxFuture<'_, bool> {
        let answer = self.0;
        Box::pin(async move { answer })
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn untrusted_key_is_rejected_and_trusted_key_is_saved() {
    let alice = Identity::generate("alice").unwrap();
    let bob = leak("bob");
    let known = temp_path("known_peers");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        for _ in 0..3 {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = handshake::accept(stream, &ctx(bob, &AcceptAnyKey)).await;
        }
    });

    for (answer, ok) in [(false, false), (true, true), (false, true)] {
        // Третий раз ключ уже сохранён: вопрос не задаётся, ответ «нет» не мешает.
        let verifier =
            KnownPeersVerifier::new(KnownPeers::load(&known).unwrap(), Arc::new(Answer(answer)));
        let result = handshake::connect(
            TcpStream::connect(addr).await.unwrap(),
            SuiteId::X25519,
            &ctx(&alice, &verifier),
        )
        .await;
        if ok {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::Untrusted(_))));
        }
    }
    srv.await.unwrap();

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

/// `close` сразу после пачки: всё из очереди уходит раньше записи Close.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_flushes_queued_messages() {
    let alice = Identity::generate("alice").unwrap();
    let bob = leak("bob");
    let (c, mut s) = pair(SuiteId::X25519, &alice, bob).await;
    const N: u32 = 3_000;
    for n in 0..N {
        c.sender.send(n.to_be_bytes().to_vec()).await.unwrap();
    }
    c.sender.close().await.unwrap();
    for n in 0..N {
        assert_eq!(
            s.receiver.receive().await.unwrap(),
            Incoming::Message(&n.to_be_bytes()[..])
        );
    }
    assert_eq!(s.receiver.receive().await.unwrap(), Incoming::Closed);
}

/// Удаление всех клонов отправителя закрывает передачу (после отправки очереди).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_all_senders_closes_the_write_side() {
    let alice = Identity::generate("alice").unwrap();
    let bob = leak("bob");
    let (c, mut s) = pair(SuiteId::X25519, &alice, bob).await;
    let clone = c.sender.clone();
    for _ in 0..100 {
        clone.send(&b"queued"[..]).await.unwrap();
    }
    drop(clone);
    drop(c.sender);
    for _ in 0..100 {
        assert_eq!(
            s.receiver.receive().await.unwrap(),
            Incoming::Message(&b"queued"[..])
        );
    }
    assert!(matches!(
        s.receiver.receive().await,
        Err(Error::ConnectionClosed)
    ));
}
