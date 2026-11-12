//! Параллельная криптография пачки (`Tuning::crypto_threads > 1`): порядок,
//! содержимое и поведение при порче записи в середине пачки.

use std::net::SocketAddr;

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

use common::crypto::SuiteId;
use common::frame::read_raw_frame;
use common::handshake::{self, HandshakeContext, Silent};
use common::trust::AcceptAnyKey;
use common::{Error, Identity, Incoming, SecureSession, Tuning};

fn tuning() -> Tuning {
    Tuning {
        crypto_threads: 4,
        ..Tuning::default()
    }
}

fn ctx(identity: &Identity) -> HandshakeContext<'_> {
    HandshakeContext {
        identity,
        verifier: &AcceptAnyKey,
        observer: &Silent,
        tuning: tuning(),
    }
}

fn leak(name: &str) -> &'static Identity {
    Box::leak(Box::new(Identity::generate(name).unwrap()))
}

/// Сообщение номер `i`: длина от 1 до 9000 байт, содержимое зависит от номера.
fn message(i: u32) -> Vec<u8> {
    let len = (i as usize * 37) % 9000 + 1;
    let mut m: Vec<u8> = (0..len).map(|k| (k as u32 ^ i) as u8).collect();
    let n = len.min(4);
    m[..n].copy_from_slice(&i.to_be_bytes()[..n]);
    m
}

async fn connect_via(addr: SocketAddr, alice: &Identity) -> SecureSession {
    handshake::connect(
        TcpStream::connect(addr).await.unwrap(),
        SuiteId::X25519,
        &ctx(alice),
    )
    .await
    .unwrap()
}

fn serve(bob: &'static Identity) -> (SocketAddr, tokio::task::JoinHandle<SecureSession>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let listener = TcpListener::from_std(listener).unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        handshake::accept(stream, &ctx(bob)).await.unwrap()
    });
    (addr, srv)
}

async fn expect_messages(s: &mut SecureSession, range: std::ops::Range<u32>) {
    for i in range {
        match s.receiver.receive().await.unwrap() {
            Incoming::Message(m) => assert_eq!(m, &message(i)[..], "message {i}"),
            Incoming::Closed => panic!("unexpected close before message {i}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_batches_keep_order_and_content_both_ways() {
    let alice = Identity::generate("alice").unwrap();
    let (addr, srv) = serve(leak("bob"));
    let mut c = connect_via(addr, &alice).await;
    let mut s = srv.await.unwrap();
    const N: u32 = 3000;

    let sender = c.sender.clone();
    let up = tokio::spawn(async move {
        for i in 0..N {
            sender.send(message(i)).await.unwrap();
        }
    });
    expect_messages(&mut s, 0..N).await;
    up.await.unwrap();

    let sender = s.sender.clone();
    let down = tokio::spawn(async move {
        for i in 0..N {
            sender.send(message(i)).await.unwrap();
        }
    });
    expect_messages(&mut c, 0..N).await;
    down.await.unwrap();

    c.sender.close().await.unwrap();
    assert_eq!(s.receiver.receive().await.unwrap(), Incoming::Closed);
}

/// Прокси: рукопожатие (4 кадра поочерёдно) пропускает как есть, затем
/// собирает `count` записей клиента, портит байт в записи `target` и отдаёт
/// серверу одним вызовом — получатель видит их одной пачкой.
async fn batch_tampering_proxy(server: SocketAddr, count: usize, target: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let server = TcpStream::connect(server).await.unwrap();
        let (mut cr, mut cw) = client.into_split();
        let (mut sr, mut sw) = server.into_split();
        for n in 0..4 {
            let frame = if n % 2 == 0 {
                read_raw_frame(&mut cr).await.unwrap()
            } else {
                read_raw_frame(&mut sr).await.unwrap()
            };
            let to = if n % 2 == 0 { &mut sw } else { &mut cw };
            to.write_all(&frame).await.unwrap();
        }
        let mut batch = Vec::new();
        for n in 0..count {
            let mut frame = read_raw_frame(&mut cr).await.unwrap();
            if n == target {
                // Середина шифртекста: заголовок кадра 5 байт, записи 9.
                let i = 14 + (frame.len() - 14 - 64) / 2;
                frame[i] ^= 0x01;
            }
            batch.extend_from_slice(&frame);
        }
        sw.write_all(&batch).await.unwrap();
        // Держим соединения открытыми, пока сервер читает.
        let _ = read_raw_frame(&mut sr).await;
        drop((cw, sw));
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tampered_record_in_a_parallel_batch_stops_after_earlier_messages() {
    let alice = Identity::generate("alice").unwrap();
    const COUNT: usize = 40;
    const TARGET: usize = 27;
    let (server_addr, srv) = serve(leak("bob"));
    let proxy = batch_tampering_proxy(server_addr, COUNT, TARGET).await;
    let c = connect_via(proxy, &alice).await;
    let mut s = srv.await.unwrap();

    // Сообщения по 1 КиБ: 40 записей — около 44 КиБ, это 4 куска по 8+ КиБ.
    let msg = |i: usize| vec![i as u8; 1024];
    for i in 0..COUNT {
        c.sender.send(msg(i)).await.unwrap();
    }
    for i in 0..TARGET {
        match s.receiver.receive().await.unwrap() {
            Incoming::Message(m) => assert_eq!(m, &msg(i)[..], "message {i}"),
            Incoming::Closed => panic!("unexpected close"),
        }
    }
    assert!(matches!(s.receiver.receive().await, Err(Error::BadMac)));
}
