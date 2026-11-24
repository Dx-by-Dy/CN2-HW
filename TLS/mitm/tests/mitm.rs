//! Интеграционные тесты посредника на loopback с фиктивными alice/bob/mallory.

use std::net::SocketAddr;
use std::sync::Arc;

use common::crypto::SuiteId;
use common::handshake::{self, HandshakeContext, Silent};
use common::trust::{AcceptAnyKey, TrustVerifier};
use common::{Error, Identity, Incoming, SecureSession, Tuning};
use mitm::decrypt::{self, DecryptConfig};
use mitm::edit::{FrameCommand, MessageCommand};
use mitm::policy::{Policy, Rule};
use mitm::relay::{self, RelayConfig, Wire};
use tokio::net::{TcpListener, TcpStream};

fn ctx<'a>(id: &'a Identity, v: &'a dyn TrustVerifier) -> HandshakeContext<'a> {
    HandshakeContext {
        identity: id,
        verifier: v,
        observer: &Silent,
        tuning: Tuning::default(),
    }
}

async fn start_server(bob: Arc<Identity>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let bob = bob.clone();
            tokio::spawn(async move {
                let Ok(mut s) = handshake::accept(stream, &ctx(&bob, &AcceptAnyKey)).await else {
                    return;
                };
                // Эхо до штатного закрытия.
                while let Ok(Incoming::Message(m)) = s.receiver.receive().await {
                    let reply = m.to_vec();
                    if s.sender.send(reply).await.is_err() {
                        return;
                    }
                }
                s.sender.shutdown().await;
            });
        }
    });
    (addr, task)
}

async fn client(
    addr: SocketAddr,
    alice: &Identity,
    v: &dyn TrustVerifier,
) -> Result<SecureSession, Error> {
    let stream = TcpStream::connect(addr).await.unwrap();
    handshake::connect(stream, SuiteId::X25519, &ctx(alice, v)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_without_edits_is_transparent() {
    let alice = Identity::generate("alice").unwrap();
    let bob = Arc::new(Identity::generate("bob").unwrap());
    let (server_addr, _srv) = start_server(bob).await;

    let m_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let m_addr = m_listener.local_addr().unwrap();
    let config = Arc::new(RelayConfig {
        server_addr: server_addr.to_string(),
        dump_limit: 32,
        wire: Wire::SecureChat,
        policy: Arc::new(Policy::<FrameCommand>::auto(Vec::new())),
    });
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = m_listener.accept().await else {
                return;
            };
            let config = config.clone();
            tokio::spawn(relay::run_session(stream, config));
        }
    });

    // Клиент идёт через посредника и получает эхо.
    let mut c = client(m_addr, &alice, &AcceptAnyKey).await.unwrap();
    c.sender.send(b"hello through mitm".to_vec()).await.unwrap();
    let Incoming::Message(reply) = c.receiver.receive().await.unwrap() else {
        panic!("expected echo");
    };
    assert_eq!(reply, b"hello through mitm");
    c.sender.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_tampering_with_handshake_breaks_the_connection() {
    let alice = Identity::generate("alice").unwrap();
    let bob = Arc::new(Identity::generate("bob").unwrap());
    let (server_addr, _srv) = start_server(bob).await;

    // Правило: испортить байт внутри kex-доли в ClientHello.
    // ClientHello в c2s — кадр номер 1; поле [kex] — доля обмена ключами.
    let rule: Rule<FrameCommand> = "c2s:1:flip kex".parse().unwrap();
    let config = Arc::new(RelayConfig {
        server_addr: server_addr.to_string(),
        dump_limit: 0,
        wire: Wire::SecureChat,
        policy: Arc::new(Policy::<FrameCommand>::auto(vec![rule])),
    });
    let m_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let m_addr = m_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = m_listener.accept().await else {
                return;
            };
            let config = config.clone();
            tokio::spawn(relay::run_session(stream, config));
        }
    });

    let result = client(m_addr, &alice, &AcceptAnyKey).await;
    assert!(
        result.is_err(),
        "tampered kex share must break the handshake"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decrypt_mode_sees_plaintext_and_passes_it_through() {
    let alice = Identity::generate("alice").unwrap();
    let bob = Arc::new(Identity::generate("bob").unwrap());
    let mallory = Identity::generate("mallory").unwrap();
    let mallory_fp = mallory.fingerprint();
    let (server_addr, _srv) = start_server(bob.clone()).await;

    let config = Arc::new(DecryptConfig {
        identity: mallory,
        server_addr: server_addr.to_string(),
        server_verifier: Arc::new(AcceptAnyKey),
        // Правило: вместо второго сообщения клиента в сервер уходит 'pwned'.
        policy: Arc::new(Policy::<MessageCommand>::auto(vec![
            "c2s:2:text pwned".parse().unwrap(),
        ])),
    });
    let m_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let m_addr = m_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = m_listener.accept().await else {
                return;
            };
            let config = config.clone();
            tokio::spawn(decrypt::run_session(stream, config));
        }
    });

    // Клиент принимает любой ключ (как будто это первое соединение).
    let mut c = client(m_addr, &alice, &AcceptAnyKey).await.unwrap();
    // Собеседник A видит имя B, но ключ — это ключ M.
    assert_eq!(c.info.peer_name, "bob");
    assert_eq!(
        common::trust::fingerprint(&c.info.peer_public_key),
        mallory_fp
    );

    // Первое сообщение проходит как есть.
    c.sender.send(b"first".to_vec()).await.unwrap();
    let Incoming::Message(r1) = c.receiver.receive().await.unwrap() else {
        panic!();
    };
    assert_eq!(r1, b"first");

    // Второе подменяется правилом c2s:2:text pwned, сервер отвечает 'pwned'.
    c.sender.send(b"second".to_vec()).await.unwrap();
    let Incoming::Message(r2) = c.receiver.receive().await.unwrap() else {
        panic!();
    };
    assert_eq!(r2, b"pwned");

    c.sender.close().await.unwrap();
}

// --- TLS 1.3 (задание 5): те же атаки поверх OpenSSL ------------------------

use common::handshake::Silent as TlsSilent;
use mitm::tls_decrypt::TlsDecryptConfig;
use tls::{TlsContext, TlsSession, handshake as tls_hs};

fn tls_hs_ctx<'a>(id: &'a Identity, v: &'a dyn TrustVerifier) -> HandshakeContext<'a> {
    HandshakeContext {
        identity: id,
        verifier: v,
        observer: &TlsSilent,
        tuning: Tuning::default(),
    }
}

/// Эхо-сервер TLS, принимает любой клиентский ключ.
async fn start_tls_server(bob: Arc<Identity>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ctx = Arc::new(TlsContext::new(&bob, None).unwrap());
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (bob, ctx) = (bob.clone(), ctx.clone());
            tokio::spawn(async move {
                let Ok(mut s) =
                    tls_hs::accept(stream, &ctx, &tls_hs_ctx(&bob, &AcceptAnyKey)).await
                else {
                    return;
                };
                while let Ok(Incoming::Message(m)) = s.receiver.receive().await {
                    if s.sender.send(m.to_vec()).await.is_err() {
                        return;
                    }
                }
                s.sender.shutdown().await;
            });
        }
    });
    (addr, task)
}

async fn tls_client(
    addr: SocketAddr,
    alice: &Identity,
    v: &dyn TrustVerifier,
) -> Result<TlsSession, Error> {
    let ctx = TlsContext::new(alice, None).unwrap();
    let stream = TcpStream::connect(addr).await.unwrap();
    tls_hs::connect(stream, SuiteId::X25519, &ctx, &tls_hs_ctx(alice, v)).await
}

/// Режим decrypt поверх TLS: M завершает TLS с каждой стороной своим ключом,
/// видит открытые сообщения и подменяет одно по правилу.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_decrypt_sees_plaintext_and_passes_it_through() {
    let alice = Identity::generate("alice").unwrap();
    let bob = Arc::new(Identity::generate("bob").unwrap());
    let mallory = Identity::generate("mallory").unwrap();
    let mallory_fp = mallory.fingerprint();
    let (server_addr, _srv) = start_tls_server(bob).await;

    let config = Arc::new(TlsDecryptConfig {
        identity: mallory,
        client_name: "alice".into(),
        suite: SuiteId::X25519,
        server_addr: server_addr.to_string(),
        server_verifier: Arc::new(AcceptAnyKey),
        policy: Arc::new(Policy::<MessageCommand>::auto(vec![
            "c2s:2:text pwned".parse().unwrap(),
        ])),
    });
    let m_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let m_addr = m_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = m_listener.accept().await else {
                return;
            };
            let config = config.clone();
            tokio::spawn(mitm::tls_decrypt::run_session(stream, config));
        }
    });

    // A принимает любой ключ: видит имя 'bob', но ключ — это ключ M.
    let mut c = tls_client(m_addr, &alice, &AcceptAnyKey).await.unwrap();
    assert_eq!(c.info.peer_name, "bob");
    assert_eq!(
        common::trust::fingerprint(&c.info.peer_public_key),
        mallory_fp
    );

    c.sender.send(b"first".to_vec()).await.unwrap();
    let Incoming::Message(r1) = c.receiver.receive().await.unwrap() else {
        panic!("expected echo");
    };
    assert_eq!(r1, b"first");

    // Второе сообщение подменяется правилом, сервер отвечает 'pwned'.
    c.sender.send(b"second".to_vec()).await.unwrap();
    let Incoming::Message(r2) = c.receiver.receive().await.unwrap() else {
        panic!("expected echo");
    };
    assert_eq!(r2, b"pwned");

    c.sender.close().await.unwrap();
}

/// Режим relay поверх TLS: M честно пересылает записи TLS, рукопожатие и обмен
/// сообщениями проходят насквозь.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_relay_without_edits_is_transparent() {
    let alice = Identity::generate("alice").unwrap();
    let bob = Arc::new(Identity::generate("bob").unwrap());
    let (server_addr, _srv) = start_tls_server(bob).await;

    let config = Arc::new(RelayConfig {
        server_addr: server_addr.to_string(),
        dump_limit: 32,
        wire: Wire::Tls,
        policy: Arc::new(Policy::<FrameCommand>::auto(Vec::new())),
    });
    let m_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let m_addr = m_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = m_listener.accept().await else {
                return;
            };
            let config = config.clone();
            tokio::spawn(relay::run_session(stream, config));
        }
    });

    let mut c = tls_client(m_addr, &alice, &AcceptAnyKey).await.unwrap();
    c.sender
        .send(b"hello through tls mitm".to_vec())
        .await
        .unwrap();
    let Incoming::Message(reply) = c.receiver.receive().await.unwrap() else {
        panic!("expected echo");
    };
    assert_eq!(reply, b"hello through tls mitm");
    c.sender.close().await.unwrap();
}

/// Режим relay поверх TLS с правкой: M портит байт внутри ClientHello.
/// Хеш ClientHello ‖ ServerHello у сторон разный, ключи рукопожатия тоже:
/// клиент не расшифровывает записи сервера, рукопожатие срывается.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_relay_tampering_breaks_the_handshake() {
    let alice = Identity::generate("alice").unwrap();
    let bob = Arc::new(Identity::generate("bob").unwrap());
    let (server_addr, _srv) = start_tls_server(bob).await;

    // ClientHello — запись номер 1 в c2s; портим байт его тела.
    let rule: Rule<FrameCommand> = "c2s:1:flip body+10".parse().unwrap();
    let config = Arc::new(RelayConfig {
        server_addr: server_addr.to_string(),
        dump_limit: 0,
        wire: Wire::Tls,
        policy: Arc::new(Policy::<FrameCommand>::auto(vec![rule])),
    });
    let m_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let m_addr = m_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = m_listener.accept().await else {
                return;
            };
            let config = config.clone();
            tokio::spawn(relay::run_session(stream, config));
        }
    });

    let result = tls_client(m_addr, &alice, &AcceptAnyKey).await;
    assert!(
        result.is_err(),
        "a tampered ClientHello must break the TLS handshake"
    );
}
