//! Сессии TLS: рукопожатие с каждой группой, доверие к ключам, закрытие,
//! обрыв без close_notify и порча записи посредником.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use common::crypto::{Ed25519, SignatureScheme, SuiteId};
use common::handshake::{HandshakeContext, Silent};
use common::trust::{AcceptAnyKey, BoxFuture, KnownPeersVerifier, TrustPrompt, TrustVerifier};
use common::{Error, Identity, Incoming, KnownPeers, Tuning};
use tls::{TlsContext, TlsSession, handshake};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

struct Peer {
    identity: Identity,
    tls: TlsContext,
}

fn peer(name: &str) -> &'static Peer {
    let identity = Identity::generate(name).unwrap();
    let tls = TlsContext::new(&identity, None).unwrap();
    Box::leak(Box::new(Peer { identity, tls }))
}

fn ctx<'a>(identity: &'a Identity, verifier: &'a dyn TrustVerifier) -> HandshakeContext<'a> {
    HandshakeContext {
        identity,
        verifier,
        observer: &Silent,
        tuning: Tuning::default(),
    }
}

/// Сервер принимает одно соединение с заданной проверкой доверия.
async fn serve_once(
    server: &'static Peer,
    verifier: &'static dyn TrustVerifier,
) -> (SocketAddr, JoinHandle<Result<TlsSession, Error>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        handshake::accept(stream, &server.tls, &ctx(&server.identity, verifier)).await
    });
    (addr, task)
}

async fn connect(
    addr: SocketAddr,
    client: &Peer,
    suite: SuiteId,
    verifier: &dyn TrustVerifier,
) -> Result<TlsSession, Error> {
    let stream = TcpStream::connect(addr).await.unwrap();
    handshake::connect(stream, suite, &client.tls, &ctx(&client.identity, verifier)).await
}

async fn expect_message(session: &mut TlsSession, expected: &[u8]) {
    match session.receiver.receive().await {
        Ok(Incoming::Message(m)) => assert_eq!(m, expected),
        other => panic!("expected a message, got {other:?}"),
    }
}

#[tokio::test]
async fn every_group_establishes_a_session_and_closes_cleanly() {
    let (alice, bob) = (peer("alice"), peer("bob"));
    for suite in SuiteId::ALL {
        let (addr, server) = serve_once(bob, &AcceptAnyKey).await;
        let mut c = connect(addr, alice, suite, &AcceptAnyKey).await.unwrap();
        let mut s = server.await.unwrap().unwrap();

        assert_eq!(c.info.suite, suite);
        assert_eq!(s.info.suite, suite);
        assert!(
            c.info.protocol.starts_with("TLSv1.3"),
            "{}",
            c.info.protocol
        );
        assert!(c.info.protocol.contains("TLS_AES_256_GCM_SHA384"));
        assert_eq!(c.info.peer_name, "bob");
        assert_eq!(s.info.peer_name, "alice");
        assert_eq!(&*s.info.peer_public_key, alice.identity.public_key());
        assert_eq!(c.info.session_id, s.info.session_id);
        assert_ne!(c.info.session_id, [0; 64]);

        c.sender.send(b"hello bob".to_vec()).await.unwrap();
        expect_message(&mut s, b"hello bob").await;
        s.sender.send(b"hi alice".to_vec()).await.unwrap();
        expect_message(&mut c, b"hi alice").await;

        // Клиент закрывает, сервер отвечает своим close_notify.
        c.sender.close().await.unwrap();
        assert_eq!(s.receiver.receive().await.unwrap(), Incoming::Closed);
        s.sender.shutdown().await;
        assert_eq!(c.receiver.receive().await.unwrap(), Incoming::Closed);
        assert!(c.sender.send(b"late".to_vec()).await.is_err());
    }
}

/// Пачка сообщений разной длины приходит целиком и по порядку.
#[tokio::test]
async fn many_messages_arrive_in_order() {
    let (alice, bob) = (peer("alice"), peer("bob"));
    let (addr, server) = serve_once(bob, &AcceptAnyKey).await;
    let c = connect(addr, alice, SuiteId::X25519, &AcceptAnyKey)
        .await
        .unwrap();
    let mut s = server.await.unwrap().unwrap();
    let message = |i: usize| vec![(i % 251) as u8; i * 37 % 5000 + 1];
    let sender = tokio::spawn(async move {
        for i in 0..2000 {
            c.sender.send(message(i)).await.unwrap();
        }
        c.sender.close().await.unwrap();
        c
    });
    for i in 0..2000 {
        expect_message(&mut s, &message(i)).await;
    }
    assert_eq!(s.receiver.receive().await.unwrap(), Incoming::Closed);
    s.sender.shutdown().await;
    sender.await.unwrap();
}

/// Ответы на вопросы о доверии по сценарию; вопросы запоминаются.
struct Scripted {
    answer: bool,
    questions: Mutex<Vec<String>>,
}

impl TrustPrompt for Scripted {
    fn confirm(&self, question: String) -> BoxFuture<'_, bool> {
        self.questions.lock().unwrap().push(question);
        let answer = self.answer;
        Box::pin(async move { answer })
    }
}

fn temp_path(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("securechat-tls-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    let _ = std::fs::remove_file(&path);
    path
}

fn verifier(known: &Path, answer: bool) -> (&'static KnownPeersVerifier, Arc<Scripted>) {
    let prompt = Arc::new(Scripted {
        answer,
        questions: Mutex::default(),
    });
    let store = KnownPeers::load(known).unwrap();
    let verifier = KnownPeersVerifier::new(store, prompt.clone());
    (Box::leak(Box::new(verifier)), prompt)
}

/// Сервер не доверяет клиенту: обе стороны рвут соединение, клиент узнаёт причину.
#[tokio::test]
async fn rejected_key_aborts_both_sides() {
    let (alice, bob) = (peer("alice"), peer("bob"));
    let (server_trust, prompt) = verifier(&temp_path("reject.known"), false);
    let (addr, server) = serve_once(bob, server_trust).await;
    let client = connect(addr, alice, SuiteId::HybridX25519MlKem768, &AcceptAnyKey).await;

    assert!(matches!(server.await.unwrap(), Err(Error::Untrusted(n)) if n == "alice"));
    match client {
        Err(Error::PeerAlert(reason)) => assert!(reason.contains("not trusted"), "{reason}"),
        Err(other) => panic!("expected the peer's reason, got {other}"),
        Ok(_) => panic!("client must not get a session"),
    }
    let questions = prompt.questions.lock().unwrap();
    assert_eq!(questions.len(), 1);
    assert!(questions[0].contains("Unknown peer 'alice'"));
}

/// Известный пользователь пришёл с другим ключом: предупреждение о смене ключа;
/// после подтверждения новый ключ сохраняется.
#[tokio::test]
async fn changed_key_is_reported_and_can_be_accepted() {
    let (alice, bob) = (peer("alice"), peer("bob"));
    let known = temp_path("changed.known");
    let old: Identity = Identity::generate("alice").unwrap();
    KnownPeers::load(&known)
        .unwrap()
        .insert("alice", Ed25519::NAME, old.public_key())
        .unwrap();

    let (server_trust, prompt) = verifier(&known, true);
    let (addr, server) = serve_once(bob, server_trust).await;
    let _client = connect(addr, alice, SuiteId::X25519, &AcceptAnyKey)
        .await
        .unwrap();
    server.await.unwrap().unwrap();

    let questions = prompt.questions.lock().unwrap();
    assert_eq!(questions.len(), 1);
    assert!(questions[0].contains("has CHANGED"), "{}", questions[0]);
    assert_eq!(
        KnownPeers::load(&known).unwrap().get("alice"),
        Some(alice.identity.public_key())
    );
}

/// Соединение оборвано без close_notify: это ошибка, а не штатное закрытие.
#[tokio::test]
async fn truncation_without_close_notify_is_detected() {
    let (alice, bob) = (peer("alice"), peer("bob"));
    let (addr, server) = serve_once(bob, &AcceptAnyKey).await;
    let mut c = connect(addr, alice, SuiteId::X25519, &AcceptAnyKey)
        .await
        .unwrap();
    let s = server.await.unwrap().unwrap();
    // Удаление сессии закрывает TCP, не отправляя close_notify.
    drop(s);
    match c.receiver.receive().await {
        Err(Error::Tls(m)) => assert!(m.contains("close_notify"), "{m}"),
        other => panic!("expected a truncation error, got {other:?}"),
    }
}

/// Посредник меняет байт зашифрованной записи: получатель обнаруживает подмену.
#[tokio::test]
async fn modified_record_is_rejected() {
    let (alice, bob) = (peer("alice"), peer("bob"));
    let (server_addr, server) = serve_once(bob, &AcceptAnyKey).await;

    // Ретранслятор TCP: по флагу портит последний байт очередного куска
    // от клиента к серверу (это тег AES-GCM записи).
    let corrupt = Arc::new(AtomicBool::new(false));
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let flag = corrupt.clone();
    tokio::spawn(async move {
        let (client, _) = proxy.accept().await.unwrap();
        let upstream = TcpStream::connect(server_addr).await.unwrap();
        let (mut cr, mut cw) = client.into_split();
        let (mut sr, mut sw) = upstream.into_split();
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut sr, &mut cw).await;
        });
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match cr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if flag.swap(false, Ordering::SeqCst) {
                buf[n - 1] ^= 0x01;
            }
            if sw.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
    });

    let c = connect(proxy_addr, alice, SuiteId::X25519, &AcceptAnyKey)
        .await
        .unwrap();
    let mut s = server.await.unwrap().unwrap();
    corrupt.store(true, Ordering::SeqCst);
    c.sender
        .send(b"transfer 100 to mallory".to_vec())
        .await
        .unwrap();
    match s.receiver.receive().await {
        Err(Error::Io(e)) => assert!(e.to_string().contains("bad record mac"), "{e}"),
        other => panic!("expected a record integrity error, got {other:?}"),
    }
}

/// Ключ формата `pem` предъявляется в TLS со своим сохранённым сертификатом.
#[tokio::test]
async fn stored_certificate_is_presented() {
    let dir = std::env::temp_dir().join(format!("securechat-tls-pem-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("carol.pem");
    let store = common::keystore::KeyFormat::Pem.store();
    store
        .save(&Identity::generate("carol").unwrap(), &path, "pw")
        .unwrap();
    let identity = common::keystore::load("carol", &path, "pw").unwrap();
    let stored = identity.certificate().unwrap().to_der().unwrap();
    let (_, presented) = common::keystore::pem::credentials(&identity).unwrap();
    assert_eq!(presented.to_der().unwrap(), stored);
    let carol: &'static Peer = Box::leak(Box::new(Peer {
        tls: TlsContext::new(&identity, None).unwrap(),
        identity,
    }));

    let bob = peer("bob");
    let (addr, server) = serve_once(bob, &AcceptAnyKey).await;
    let stream = TcpStream::connect(addr).await.unwrap();
    // Проверка доверия на стороне клиента не нужна; сертификат видит сервер.
    let _c = handshake::connect(
        stream,
        SuiteId::X25519,
        &carol.tls,
        &ctx(&carol.identity, &AcceptAnyKey),
    )
    .await
    .unwrap();
    let s = server.await.unwrap().unwrap();
    assert_eq!(s.info.peer_name, "carol");
    assert_eq!(&*s.info.peer_public_key, carol.identity.public_key());
}
