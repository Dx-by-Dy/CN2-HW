//! Сценарии замеров. Каждая функция — один прогон, результат — одно число.
//!
//! Клиентская сторона выполняется в рантайме клиента стенда, серверная —
//! в рантайме сервера (при `Layout::Split` это разные потоки, как у двух процессов).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use common::crypto::{SuiteId, X25519Suite};
use common::record::{ContentType, Direction, DirectionKeys, RecordProtection};
use common::{Error, Incoming, Tuning};
use tls::ChatSession;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

use crate::rig::Rig;
use crate::setup::{Peers, Protocol, random_messages};

/// Сколько разных случайных сообщений перебирается в потоке.
const MESSAGE_POOL: usize = 64;

/// Слушающий сокет на loopback. Создаётся синхронно, а в рантайм нужной
/// стороны переводится через [`TcpListener::from_std`].
fn bind() -> (std::net::TcpListener, SocketAddr) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    listener
        .set_nonblocking(true)
        .expect("non-blocking listener");
    let addr = listener.local_addr().expect("listener address");
    (listener, addr)
}

/// Сервер на своём рантайме: принять одно соединение, выполнить рукопожатие и `body`.
fn serve_one<F, Fut>(
    rig: &Rig,
    peers: &Arc<Peers>,
    protocol: Protocol,
    body: F,
) -> (SocketAddr, JoinHandle<Fut::Output>)
where
    F: FnOnce(ChatSession) -> Fut + Send + 'static,
    Fut: Future + Send + 'static,
    Fut::Output: Send + 'static,
{
    let (listener, addr) = bind();
    let peers = peers.clone();
    let server_tuning = rig.server_tuning();
    let task = rig.server.spawn(async move {
        let listener = TcpListener::from_std(listener).expect("listener");
        let (stream, _) = listener.accept().await.expect("accept");
        let session = accept(stream, protocol, &peers, server_tuning).await;
        body(session).await
    });
    (addr, task)
}

async fn connect(
    addr: SocketAddr,
    protocol: Protocol,
    suite: SuiteId,
    peers: &Peers,
    tuning: Tuning,
) -> ChatSession {
    let stream = TcpStream::connect(addr).await.expect("connect");
    peers
        .client_transport(protocol)
        .connect(stream, suite, &peers.client_ctx(tuning))
        .await
        .expect("client handshake")
}

async fn accept(
    stream: TcpStream,
    protocol: Protocol,
    peers: &Peers,
    tuning: Tuning,
) -> ChatSession {
    peers
        .server_transport(protocol)
        .accept(stream, &peers.server_ctx(tuning))
        .await
        .expect("server handshake")
}

/// Сервер дочитывает до штатного закрытия сессии клиентом.
async fn expect_close(server: &mut ChatSession) {
    match server.receiver.receive().await {
        Ok(Incoming::Closed) => server.sender.shutdown().await,
        other => panic!("server expected Close, got {other:?}"),
    }
}

/// (а) Соединений в секунду: TCP-соединение, рукопожатие с проверкой ключей,
/// штатное закрытие (Close в одну сторону, закрытие в другую).
/// `parallel` клиентов работают одновременно, каждый — последовательно.
pub fn handshakes(
    rig: &Rig,
    peers: &Arc<Peers>,
    protocol: Protocol,
    suite: SuiteId,
    count: usize,
    parallel: usize,
) -> f64 {
    let (listener, addr) = bind();
    let (tuning, server_tuning) = (rig.tuning(), rig.server_tuning());

    let server_peers = peers.clone();
    let server = rig.server.spawn(async move {
        let listener = TcpListener::from_std(listener).expect("listener");
        let mut sessions = JoinSet::new();
        for _ in 0..count {
            let (stream, _) = listener.accept().await.expect("accept");
            let peers = server_peers.clone();
            sessions.spawn(async move {
                let mut s = accept(stream, protocol, &peers, server_tuning).await;
                expect_close(&mut s).await;
            });
        }
        while let Some(r) = sessions.join_next().await {
            r.expect("server session task");
        }
    });

    let peers = peers.clone();
    rig.run(async move {
        let start = Instant::now();
        let mut clients = JoinSet::new();
        for worker in 0..parallel {
            let n = count / parallel + usize::from(worker < count % parallel);
            let peers = peers.clone();
            clients.spawn(async move {
                for _ in 0..n {
                    let mut s = connect(addr, protocol, suite, &peers, tuning).await;
                    s.sender.close().await.expect("close");
                    // Ждём, пока сервер закроет соединение со своей стороны
                    // (SecureChat: конец TCP, TLS: ответный close_notify).
                    match s.receiver.receive().await {
                        Err(Error::ConnectionClosed) | Ok(Incoming::Closed) => {}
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
    })
}

/// (б) Сообщений в секунду: поток случайных сообщений от клиента к серверу;
/// время — до приёма и проверки последнего сообщения. `parallel` соединений
/// передают одновременно (`count` сообщений на всех), результат — суммарный.
/// Отсчёт начинается, когда все соединения установлены.
pub fn stream(
    rig: &Rig,
    peers: &Arc<Peers>,
    protocol: Protocol,
    suite: SuiteId,
    size: usize,
    count: usize,
    parallel: usize,
) -> f64 {
    let share = move |k: usize| count / parallel + usize::from(k < count % parallel);
    let (listener, addr) = bind();
    let (tuning, server_tuning) = (rig.tuning(), rig.server_tuning());
    let server_peers = peers.clone();
    let server = rig.server.spawn(async move {
        let listener = TcpListener::from_std(listener).expect("listener");
        let mut sessions = JoinSet::new();
        for _ in 0..parallel {
            let (stream, _) = listener.accept().await.expect("accept");
            let peers = server_peers.clone();
            sessions.spawn(async move {
                let mut s = accept(stream, protocol, &peers, server_tuning).await;
                // Сколько сообщений ждать, клиент сообщает первым сообщением.
                let n = match s.receiver.receive().await {
                    Ok(Incoming::Message(m)) => u64::from_be_bytes(m.try_into().expect("count")),
                    other => panic!("expected the message count, got {other:?}"),
                };
                for _ in 0..n {
                    match s.receiver.receive().await {
                        Ok(Incoming::Message(m)) => assert_eq!(m.len(), size),
                        other => panic!("expected a message, got {other:?}"),
                    }
                }
                let end = Instant::now();
                expect_close(&mut s).await;
                end
            });
        }
        let mut last = None;
        while let Some(r) = sessions.join_next().await {
            let end = r.expect("server session task");
            last = Some(last.map_or(end, |l: Instant| l.max(end)));
        }
        last.expect("at least one session")
    });
    let messages = Arc::new(random_messages(size, MESSAGE_POOL));
    let peers = peers.clone();
    rig.run(async move {
        let mut clients = Vec::with_capacity(parallel);
        for k in 0..parallel {
            let client = connect(addr, protocol, suite, &peers, tuning).await;
            let n = share(k) as u64;
            client
                .sender
                .send(n.to_be_bytes().to_vec())
                .await
                .expect("send");
            clients.push((client, share(k)));
        }
        let send_all = |client: ChatSession, n: usize, messages: Arc<Vec<Vec<u8>>>| async move {
            for i in 0..n {
                client
                    .sender
                    .send(messages[i % MESSAGE_POOL].clone())
                    .await
                    .expect("send");
            }
            client.sender.close().await.expect("close");
            client
        };
        let start = Instant::now();
        // Клиентов держим до конца: удаление получателя закрыло бы чтение.
        let mut done = Vec::with_capacity(parallel);
        if parallel == 1 {
            // Одно соединение — прямо в потоке замера, как `main` программы
            // client. В задаче на рабочем потоке задача записи, разбуженная
            // отправителем, попадала бы в тот же поток (слот LIFO планировщика
            // tokio), и запечатывание шло бы по очереди с отправкой, а не
            // параллельно: поток на 6–7 % ниже.
            let (client, n) = clients.pop().expect("client");
            done.push(send_all(client, n, messages).await);
        } else {
            let mut senders = JoinSet::new();
            for (client, n) in clients {
                senders.spawn(send_all(client, n, messages.clone()));
            }
            while let Some(r) = senders.join_next().await {
                done.push(r.expect("client task"));
            }
        }
        let end = server.await.expect("server task");
        count as f64 / (end - start).as_secs_f64()
    })
}

/// Время круга: сообщение клиента серверу и обратно (эхо), в микросекундах.
pub fn pingpong(
    rig: &Rig,
    peers: &Arc<Peers>,
    protocol: Protocol,
    suite: SuiteId,
    size: usize,
    rounds: usize,
) -> f64 {
    let (addr, echo) = serve_one(rig, peers, protocol, |mut s| async move {
        while let Ok(Incoming::Message(m)) = s.receiver.receive().await {
            let reply = m.to_vec();
            if s.sender.send(reply).await.is_err() {
                break;
            }
        }
    });
    let message = random_messages(size, 1).pop().expect("message");
    let (peers, tuning) = (peers.clone(), rig.tuning());
    rig.run(async move {
        let mut client = connect(addr, protocol, suite, &peers, tuning).await;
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
        echo.await.expect("echo task");
        rtt
    })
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

/// MSS установленного TCP-соединения на loopback (проверка настройки MTU).
pub fn loopback_mss(rig: &Rig) -> u32 {
    let (listener, addr) = bind();
    let server = rig.server.spawn(async move {
        let listener = TcpListener::from_std(listener).expect("listener");
        let _ = listener.accept().await.expect("accept");
    });
    rig.run(async move {
        let stream = TcpStream::connect(addr).await.expect("connect");
        let mss = socket2::SockRef::from(&stream)
            .tcp_mss()
            .expect("TCP_MAXSEG");
        server.await.expect("server task");
        mss
    })
}
