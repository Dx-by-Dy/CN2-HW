//! Рукопожатие.
//!
//! ```text
//! Клиент                                              Сервер
//! ClientHello(версия, набор, имя, ключ Ed25519, доля обмена) ->
//!                                [проверка доверия к ключу клиента]
//!     <- ServerHello(версия, набор, имя, ключ Ed25519, доля обмена)
//! [проверка доверия к ключу сервера]
//! обе стороны: H = Hash(ClientHello ‖ ServerHello),
//!              ключи направлений = KDF(соль H, общий секрет)
//! Record[Auth](Rc ‖ Sign(«client auth» ‖ H ‖ Rc)) ->
//!     <- Record[Auth](Rs ‖ Sign(«server auth» ‖ H ‖ Rc ‖ Rs))
//! идентификатор сессии = Rc ‖ Rs
//! ```
//!
//! Подпись покрывает хеш рукопожатия, поэтому посредник не может подменить
//! доли обмена ключами, передав настоящие открытые ключи пользователей.

use std::net::SocketAddr;

use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

use crate::Error;
use crate::crypto::{
    CipherSuite, HashFunction, HybridSuite, KeyExchange, MlKem768Suite, SignatureScheme, SuiteId,
    X25519Suite, random_bytes,
};
use crate::frame::{Frame, FrameKind};
use crate::hello::{Hello, PROTOCOL_VERSION, validate_name};
use crate::identity::Identity;
use crate::record::{ContentType, Direction, DirectionKeys, RecordProtection};
use crate::sender::SessionSender;
use crate::session::{
    INITIAL_READ_BYTES, RANDOM_LEN, Role, SESSION_ID_LEN, SecureSession, SessionInfo,
    SessionReceiver, alert_error, alert_frame,
};
use crate::trust::{PeerIdentity, TrustVerifier, fingerprint};
use crate::tuning::Tuning;

const CLIENT_AUTH_LABEL: &[u8] = b"securechat v1 client auth\0";
const SERVER_AUTH_LABEL: &[u8] = b"securechat v1 server auth\0";

/// Получатель сообщений о ходе рукопожатия.
pub trait HandshakeObserver: Send + Sync {
    fn stage(&self, message: &str);
}

impl<F: Fn(&str) + Send + Sync> HandshakeObserver for F {
    fn stage(&self, message: &str) {
        self(message)
    }
}

/// Наблюдатель, который ничего не выводит.
pub struct Silent;

impl HandshakeObserver for Silent {
    fn stage(&self, _message: &str) {}
}

/// Всё, что нужно стороне для рукопожатия.
pub struct HandshakeContext<'a> {
    pub identity: &'a Identity,
    pub verifier: &'a dyn TrustVerifier,
    pub observer: &'a dyn HandshakeObserver,
    /// Параметры ввода-вывода установленной сессии.
    pub tuning: Tuning,
}

/// Рукопожатие со стороны клиента с выбранным набором алгоритмов.
pub async fn connect(
    stream: TcpStream,
    suite: SuiteId,
    ctx: &HandshakeContext<'_>,
) -> Result<SecureSession, Error> {
    let mut t = Transport::new(stream, ctx.tuning)?;
    let result = match suite {
        SuiteId::X25519 => run_client::<X25519Suite>(&mut t, ctx).await,
        SuiteId::MlKem768 => run_client::<MlKem768Suite>(&mut t, ctx).await,
        SuiteId::HybridX25519MlKem768 => run_client::<HybridSuite>(&mut t, ctx).await,
    };
    t.finish(result).await
}

/// Рукопожатие со стороны сервера; набор алгоритмов выбирает клиент.
pub async fn accept(stream: TcpStream, ctx: &HandshakeContext<'_>) -> Result<SecureSession, Error> {
    receive_client_hello(stream, ctx.tuning)
        .await?
        .complete(ctx)
        .await
}

/// Сервер прочитал ClientHello, но ещё не ответил.
///
/// Обычный сервер сразу продолжает через [`PendingAccept::complete`]. Посредник
/// (`mitm decrypt`) сначала узнаёт имя клиента и набор алгоритмов, подключается
/// к настоящему серверу от имени клиента и только потом отвечает.
pub struct PendingAccept {
    t: Transport,
    frame: Frame,
    hello: Hello,
    suite: SuiteId,
}

/// Первый шаг сервера: принять и проверить ClientHello.
pub async fn receive_client_hello(
    stream: TcpStream,
    tuning: Tuning,
) -> Result<PendingAccept, Error> {
    let mut t = Transport::new(stream, tuning)?;
    let read = async {
        let frame = t.recv(FrameKind::ClientHello).await?;
        let hello = Hello::decode(&frame.payload)?;
        if hello.version != PROTOCOL_VERSION {
            return Err(Error::UnsupportedVersion(hello.version));
        }
        let suite = SuiteId::from_u8(hello.suite).ok_or(Error::UnsupportedSuite(hello.suite))?;
        Ok((frame, hello, suite))
    };
    match read.await {
        Ok((frame, hello, suite)) => Ok(PendingAccept {
            t,
            frame,
            hello,
            suite,
        }),
        Err(e) => Err(t.fail(e).await),
    }
}

impl PendingAccept {
    /// Имя, которое назвал клиент (ещё не проверено).
    pub fn client_name(&self) -> &str {
        &self.hello.name
    }

    /// Открытый ключ клиента из ClientHello.
    pub fn client_key(&self) -> &[u8] {
        &self.hello.identity_key
    }

    /// Набор алгоритмов, выбранный клиентом.
    pub fn suite(&self) -> SuiteId {
        self.suite
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.t.peer_addr
    }

    /// Продолжить рукопожатие: проверка клиента, ServerHello, аутентификация.
    pub async fn complete(self, ctx: &HandshakeContext<'_>) -> Result<SecureSession, Error> {
        let Self {
            mut t,
            frame,
            hello,
            suite,
        } = self;
        let result = match suite {
            SuiteId::X25519 => run_server::<X25519Suite>(&mut t, ctx, frame, hello).await,
            SuiteId::MlKem768 => run_server::<MlKem768Suite>(&mut t, ctx, frame, hello).await,
            SuiteId::HybridX25519MlKem768 => {
                run_server::<HybridSuite>(&mut t, ctx, frame, hello).await
            }
        };
        t.finish(result).await
    }

    /// Отказать клиенту: Alert с причиной и закрытие соединения.
    pub async fn reject(self, reason: &str) {
        self.t.fail(Error::Other(reason.to_owned())).await;
    }
}

struct Transport {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    peer_addr: SocketAddr,
    tuning: Tuning,
}

impl Transport {
    fn new(stream: TcpStream, tuning: Tuning) -> Result<Self, Error> {
        stream.set_nodelay(true)?;
        let peer_addr = stream.peer_addr()?;
        let (reader, writer) = stream.into_split();
        Ok(Self {
            // Сообщения рукопожатия маленькие; буфер сессии потом растёт сам.
            reader: BufReader::with_capacity(
                INITIAL_READ_BYTES.min(tuning.read_buffer_bytes.max(1)),
                reader,
            ),
            writer,
            peer_addr,
            tuning,
        })
    }

    async fn send(&mut self, frame: &Frame) -> Result<(), Error> {
        frame.write_to(&mut self.writer).await
    }

    /// Отправка уже закодированного кадра (запечатанной записи).
    async fn send_encoded(&mut self, frame: &[u8]) -> Result<(), Error> {
        self.writer.write_all(frame).await?;
        Ok(())
    }

    async fn recv(&mut self, expected: FrameKind) -> Result<Frame, Error> {
        let frame = Frame::read_from(&mut self.reader).await?;
        match frame.kind {
            FrameKind::Alert => Err(alert_error(&frame.payload)),
            kind if kind == expected => Ok(frame),
            kind => Err(Error::Unexpected(format!(
                "expected {}, got {}",
                expected.name(),
                kind.name()
            ))),
        }
    }

    /// Сборка сессии из транспорта либо уведомление собеседника об ошибке.
    async fn finish(self, result: Result<Established, Error>) -> Result<SecureSession, Error> {
        match result {
            Ok(build) => Ok(build(self.writer, self.reader, &self.tuning)),
            Err(e) => Err(self.fail(e).await),
        }
    }

    /// Сообщить собеседнику причину ошибки (если уместно) и закрыть передачу.
    async fn fail(self, e: Error) -> Error {
        let mut writer = self.writer;
        if e.should_alert() {
            let _ = alert_frame(&e.to_string()).write_to(&mut writer).await;
        }
        let _ = writer.shutdown().await;
        e
    }
}

/// Отложенная сборка сессии: набор алгоритмов известен только внутри `run_*`.
type Established =
    Box<dyn FnOnce(OwnedWriteHalf, BufReader<OwnedReadHalf>, &Tuning) -> SecureSession + Send>;

fn established<S: CipherSuite>(
    info: SessionInfo,
    send: RecordProtection<S>,
    recv: RecordProtection<S>,
) -> Established {
    Box::new(move |writer, reader, tuning| {
        let role = info.role;
        SecureSession {
            info,
            sender: SessionSender::spawn(writer, Box::new(send), tuning, role),
            receiver: SessionReceiver::new(reader, Box::new(recv), tuning, role),
        }
    })
}

fn our_hello<S: CipherSuite>(identity: &Identity, kex_share: Vec<u8>) -> Hello {
    Hello {
        version: PROTOCOL_VERSION,
        suite: S::ID as u8,
        name: identity.name().to_owned(),
        identity_key: identity.public_key().to_vec(),
        kex_share,
    }
}

async fn check_peer<S: CipherSuite>(
    t: &Transport,
    ctx: &HandshakeContext<'_>,
    hello: &Hello,
) -> Result<(), Error> {
    validate_name(&hello.name)?;
    if hello.identity_key.len() != <S::Sig as SignatureScheme>::PUBLIC_KEY_LEN {
        return Err(Error::Malformed("identity key has wrong length".into()));
    }
    let outcome = ctx
        .verifier
        .verify(PeerIdentity {
            name: &hello.name,
            algorithm: <S::Sig as SignatureScheme>::NAME,
            public_key: &hello.identity_key,
            addr: t.peer_addr,
        })
        .await?;
    ctx.observer.stage(&format!(
        "Peer '{}' key {}: {}",
        hello.name,
        fingerprint(&hello.identity_key),
        outcome.describe()
    ));
    Ok(())
}

/// Ключи обоих направлений; до конца рукопожатия MAC привязан к его хешу.
fn session_keys<S: CipherSuite>(
    shared: &[u8],
    transcript: &[u8],
    role: Role,
) -> Result<(RecordProtection<S>, RecordProtection<S>), Error> {
    let (out, inc) = match role {
        Role::Client => (Direction::ClientToServer, Direction::ServerToClient),
        Role::Server => (Direction::ServerToClient, Direction::ClientToServer),
    };
    Ok((
        RecordProtection::new(DirectionKeys::derive(shared, transcript, out)?, transcript),
        RecordProtection::new(DirectionKeys::derive(shared, transcript, inc)?, transcript),
    ))
}

/// Сообщение, которое подписывает сторона при подтверждении личности.
fn auth_message(label: &[u8], transcript: &[u8], randoms: &[&[u8]]) -> Vec<u8> {
    let mut m = label.to_vec();
    m.extend_from_slice(transcript);
    for r in randoms {
        m.extend_from_slice(r);
    }
    m
}

async fn send_auth<S: CipherSuite>(
    t: &mut Transport,
    send: &mut RecordProtection<S>,
    random: &[u8; RANDOM_LEN],
    signature: &[u8],
) -> Result<(), Error> {
    let frame = send.seal(ContentType::Auth, &[&random[..], signature].concat())?;
    t.send_encoded(&frame).await
}

/// Приём записи Auth: случайное сообщение собеседника и его подпись.
async fn recv_auth<S: CipherSuite>(
    t: &mut Transport,
    recv: &mut RecordProtection<S>,
) -> Result<([u8; RANDOM_LEN], Vec<u8>), Error> {
    let mut frame = t.recv(FrameKind::Record).await?;
    let (content, body) = recv.open_in_place(&mut frame.payload)?;
    if content != ContentType::Auth {
        return Err(Error::Unexpected(format!(
            "expected Auth record, got {content:?}"
        )));
    }
    if body.len() != RANDOM_LEN + <S::Sig as SignatureScheme>::SIGNATURE_LEN {
        return Err(Error::Malformed(
            "authentication record has wrong length".into(),
        ));
    }
    let (random, signature) = body.split_at(RANDOM_LEN);
    Ok((random.try_into().unwrap(), signature.to_vec()))
}

fn session_id(client: &[u8; RANDOM_LEN], server: &[u8; RANDOM_LEN]) -> [u8; SESSION_ID_LEN] {
    let mut id = [0u8; SESSION_ID_LEN];
    id[..RANDOM_LEN].copy_from_slice(client);
    id[RANDOM_LEN..].copy_from_slice(server);
    id
}

async fn run_client<S: CipherSuite>(
    t: &mut Transport,
    ctx: &HandshakeContext<'_>,
) -> Result<Established, Error> {
    let obs = ctx.observer;
    let (kex_secret, share) = S::Kex::initiate()?;
    let client_hello = Frame::new(
        FrameKind::ClientHello,
        our_hello::<S>(ctx.identity, share).encode(),
    );
    t.send(&client_hello).await?;
    obs.stage(&format!(
        "Sent ClientHello as '{}' (suite: {})",
        ctx.identity.name(),
        S::ID
    ));

    let server_hello = t.recv(FrameKind::ServerHello).await?;
    let server = Hello::decode(&server_hello.payload)?;
    if server.version != PROTOCOL_VERSION {
        return Err(Error::UnsupportedVersion(server.version));
    }
    if server.suite != S::ID as u8 {
        return Err(Error::UnsupportedSuite(server.suite));
    }
    obs.stage(&format!("Received ServerHello from '{}'", server.name));
    check_peer::<S>(t, ctx, &server).await?;

    let shared = S::Kex::complete(kex_secret, &server.kex_share)?;
    let transcript = S::Hash::digest(&[&client_hello.encode(), &server_hello.encode()]);
    let transcript = transcript.as_ref();
    let (mut send, mut recv) = session_keys::<S>(&shared, transcript, Role::Client)?;
    obs.stage(&format!(
        "{} key exchange complete, session keys derived",
        S::Kex::name()
    ));

    let client_random = random_bytes::<RANDOM_LEN>()?;
    let signature = ctx.identity.sign(&auth_message(
        CLIENT_AUTH_LABEL,
        transcript,
        &[&client_random],
    ));
    send_auth(t, &mut send, &client_random, &signature).await?;
    obs.stage("Sent signed random message (client authentication)");

    let (server_random, signature) = recv_auth(t, &mut recv).await?;
    S::Sig::verify(
        &server.identity_key,
        &auth_message(
            SERVER_AUTH_LABEL,
            transcript,
            &[&client_random, &server_random],
        ),
        &signature,
    )?;
    obs.stage(&format!(
        "Server '{}' proved possession of its private key",
        server.name
    ));

    let session_id = session_id(&client_random, &server_random);
    send.set_binding(&session_id);
    recv.set_binding(&session_id);
    let info = SessionInfo {
        role: Role::Client,
        peer_name: server.name,
        peer_public_key: server.identity_key.into_boxed_slice(),
        peer_addr: t.peer_addr,
        suite: S::ID,
        protocol: format!("SecureChat v{PROTOCOL_VERSION}, {}", S::ID),
        session_id,
    };
    Ok(established(info, send, recv))
}

async fn run_server<S: CipherSuite>(
    t: &mut Transport,
    ctx: &HandshakeContext<'_>,
    client_hello: Frame,
    client: Hello,
) -> Result<Established, Error> {
    let obs = ctx.observer;
    obs.stage(&format!(
        "Received ClientHello from '{}' (suite: {})",
        client.name,
        S::ID
    ));
    check_peer::<S>(t, ctx, &client).await?;

    let (share, shared) = S::Kex::respond(&client.kex_share)?;
    let server_hello = Frame::new(
        FrameKind::ServerHello,
        our_hello::<S>(ctx.identity, share).encode(),
    );
    t.send(&server_hello).await?;
    obs.stage(&format!("Sent ServerHello as '{}'", ctx.identity.name()));

    let transcript = S::Hash::digest(&[&client_hello.encode(), &server_hello.encode()]);
    let transcript = transcript.as_ref();
    let (mut send, mut recv) = session_keys::<S>(&shared, transcript, Role::Server)?;
    obs.stage(&format!(
        "{} key exchange complete, session keys derived",
        S::Kex::name()
    ));

    let (client_random, signature) = recv_auth(t, &mut recv).await?;
    S::Sig::verify(
        &client.identity_key,
        &auth_message(CLIENT_AUTH_LABEL, transcript, &[&client_random]),
        &signature,
    )?;
    obs.stage(&format!(
        "Client '{}' proved possession of its private key",
        client.name
    ));

    let server_random = random_bytes::<RANDOM_LEN>()?;
    let signature = ctx.identity.sign(&auth_message(
        SERVER_AUTH_LABEL,
        transcript,
        &[&client_random, &server_random],
    ));
    send_auth(t, &mut send, &server_random, &signature).await?;
    obs.stage("Sent signed random message (server authentication)");

    let session_id = session_id(&client_random, &server_random);
    send.set_binding(&session_id);
    recv.set_binding(&session_id);
    let info = SessionInfo {
        role: Role::Server,
        peer_name: client.name,
        peer_public_key: client.identity_key.into_boxed_slice(),
        peer_addr: t.peer_addr,
        suite: S::ID,
        protocol: format!("SecureChat v{PROTOCOL_VERSION}, {}", S::ID),
        session_id,
    };
    Ok(established(info, send, recv))
}
