//! Сценарии замеров. Каждая функция — один прогон, результат — одно число.

use std::sync::Arc;
use std::time::Instant;

use common::crypto::{SuiteId, X25519Suite};
use common::handshake;
use common::record::{ContentType, Direction, DirectionKeys, RecordProtection};
use common::{Error, Incoming};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use crate::setup::{Peers, random_messages};

/// Сколько разных случайных сообщений перебирается в потоке.
const MESSAGE_POOL: usize = 64;

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback")
}

/// (а) Соединений в секунду: TCP-соединение, рукопожатие с проверкой ключей,
/// штатное закрытие (Close в одну сторону, закрытие в другую).
/// `parallel` клиентов работают одновременно, каждый — последовательно.
pub async fn handshakes(peers: Arc<Peers>, suite: SuiteId, count: usize, parallel: usize) -> f64 {
    let listener = listener().await;
    let addr = listener.local_addr().expect("address");

    let server_peers = peers.clone();
    let server = tokio::spawn(async move {
        let mut sessions = JoinSet::new();
        for _ in 0..count {
            let (stream, _) = listener.accept().await.expect("accept");
            let peers = server_peers.clone();
            sessions.spawn(async move {
                let mut s = handshake::accept(stream, &peers.server_ctx())
                    .await
                    .expect("server handshake");
                match s.receiver.receive().await {
                    Ok(Incoming::Closed) => s.sender.shutdown().await,
                    other => panic!("server expected Close, got {other:?}"),
                }
            });
        }
        while let Some(r) = sessions.join_next().await {
            r.expect("server session task");
        }
    });

    let start = Instant::now();
    let mut clients = JoinSet::new();
    for worker in 0..parallel {
        let n = count / parallel + usize::from(worker < count % parallel);
        let peers = peers.clone();
        clients.spawn(async move {
            for _ in 0..n {
                let stream = TcpStream::connect(addr).await.expect("connect");
                let mut s = handshake::connect(stream, suite, &peers.client_ctx())
                    .await
                    .expect("client handshake");
                s.sender.close().await.expect("close");
                // Ждём, пока сервер закроет соединение со своей стороны.
                match s.receiver.receive().await {
                    Err(Error::ConnectionClosed) => {}
                    other => panic!("client expected end of stream, got {other:?}"),
                }
            }
        });
    }
    while let Some(r) = clients.join_next().await {
        r.expect("client task");
    }
    let elapsed = start.elapsed();
    server.await.expect("server task");
    count as f64 / elapsed.as_secs_f64()
}

/// (б) Сообщений в секунду в одном соединении: поток случайных сообщений
/// от клиента к серверу; время — до приёма и проверки последнего сообщения.
pub async fn stream(peers: &Peers, suite: SuiteId, size: usize, count: usize) -> f64 {
    let listener = listener().await;
    let (client, mut server) = peers.pair(&listener, suite).await;
    let messages = random_messages(size, MESSAGE_POOL);

    let receiver = tokio::spawn(async move {
        for _ in 0..count {
            match server.receiver.receive().await {
                Ok(Incoming::Message(m)) => assert_eq!(m.len(), size),
                other => panic!("expected a message, got {other:?}"),
            }
        }
        Instant::now()
    });

    let start = Instant::now();
    for i in 0..count {
        client
            .sender
            .send(messages[i % MESSAGE_POOL].clone())
            .await
            .expect("send");
    }
    let end = receiver.await.expect("receiver task");
    client.sender.close().await.expect("close");
    count as f64 / (end - start).as_secs_f64()
}

/// Время круга: сообщение клиенту серверу и обратно (эхо), в микросекундах.
pub async fn pingpong(peers: &Peers, suite: SuiteId, size: usize, rounds: usize) -> f64 {
    let listener = listener().await;
    let (mut client, mut server) = peers.pair(&listener, suite).await;
    let echo = tokio::spawn(async move {
        while let Ok(Incoming::Message(m)) = server.receiver.receive().await {
            let reply = m.to_vec();
            if server.sender.send(reply).await.is_err() {
                break;
            }
        }
    });
    let message = random_messages(size, 1).pop().expect("message");

    let start = Instant::now();
    for _ in 0..rounds {
        client.sender.send(message.clone()).await.expect("send");
        match client.receiver.receive().await {
            Ok(Incoming::Message(m)) => assert_eq!(m.len(), size),
            other => panic!("expected echo, got {other:?}"),
        }
    }
    let rtt = start.elapsed().as_secs_f64() * 1e6 / rounds as f64;
    client.sender.close().await.expect("close");
    let _ = echo.await;
    rtt
}

/// Уровень записей в памяти (без сети): запечатать и открыть, нс на сообщение.
/// Это стоимость одной криптографии: AES-256-CTR + HMAC-SHA-512 в обе стороны.
pub fn record(size: usize, count: usize) -> f64 {
    let keys = || {
        DirectionKeys::<X25519Suite>::derive(&[1; 32], &[2; 64], Direction::ClientToServer)
            .expect("keys")
    };
    let mut tx = RecordProtection::new(keys(), &[3; 64]);
    let mut rx = RecordProtection::new(keys(), &[3; 64]);
    let messages = random_messages(size, MESSAGE_POOL);
    let (mut frame, mut payload) = (Vec::new(), Vec::new());

    let start = Instant::now();
    for i in 0..count {
        frame.clear();
        tx.seal_frame(ContentType::Data, &messages[i % MESSAGE_POOL], &mut frame)
            .expect("seal");
        // Копия данных кадра — как чтение из сокета в буфер получателя.
        payload.clear();
        payload.extend_from_slice(&frame[5..]);
        let (_, data) = rx.open_in_place(&mut payload).expect("open");
        assert_eq!(data.len(), size);
    }
    start.elapsed().as_nanos() as f64 / count as f64
}
