//! Обмен сообщениями поверх установленного соединения TLS.
//!
//! TLS — поток байтов, поэтому сообщения идут кадрами
//! `[тип: 1 байт][длина: 4 байта BE][данные]`:
//!
//! | Тип | Кадр | Когда |
//! |-----|------|-------|
//! | `0x01` | Ready | конец рукопожатия: сторона доверяет ключу собеседника |
//! | `0x10` | Data | сообщение пользователя |
//! | `0x7f` | Abort | причина разрыва (текст) |
//!
//! Шифрование и целостность — записи TLS (AES-256-GCM, номер записи входит в
//! nonce). Штатное закрытие — `close_notify` TLS. Конец потока без него —
//! ошибка: так обнаруживается обрыв или усечение соединения посредником.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use common::{Error, Incoming, MAX_MESSAGE_LEN};
use foreign_types::ForeignTypeRef;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
    ReadBuf,
};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_openssl::SslStream;

pub(crate) type Stream = SslStream<TcpStream>;

/// Половины потока TLS для приёма и отправки. В отличие от `tokio::io::split`,
/// дают доступ к состоянию сессии OpenSSL (получен ли `close_notify`).
/// Блокировка берётся только на время одного опроса.
pub(crate) fn split(stream: Stream) -> (ReadHalf, WriteHalf) {
    let shared = Arc::new(Mutex::new(stream));
    (ReadHalf(shared.clone()), WriteHalf(shared))
}

pub(crate) struct ReadHalf(Arc<Mutex<Stream>>);
pub(crate) struct WriteHalf(Arc<Mutex<Stream>>);

impl ReadHalf {
    /// Собеседник штатно закрыл TLS. На конце потока без `close_notify`
    /// OpenSSL (как и при `close_notify`) возвращает 0 байт, различает их
    /// только состояние сессии.
    fn close_notify_received(&self) -> bool {
        let stream = self.0.lock().unwrap();
        let state = unsafe { openssl_sys::SSL_get_shutdown(stream.ssl().as_ptr()) };
        state & openssl_sys::SSL_RECEIVED_SHUTDOWN != 0
    }
}

impl AsyncRead for ReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0.lock().unwrap()).poll_read(cx, buf)
    }
}

impl AsyncWrite for WriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0.lock().unwrap()).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0.lock().unwrap()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0.lock().unwrap()).poll_shutdown(cx)
    }
}

pub(crate) const FRAME_HEADER_LEN: usize = 5;
/// Наибольшая длина данных кадра.
const MAX_FRAME_PAYLOAD: usize = 1 << 20;
/// Причина разрыва обрезается до 1 КиБ.
const MAX_REASON_LEN: usize = 1024;
/// Сколько байт кадров писатель собирает в одну запись в поток TLS
/// (OpenSSL режет её на записи TLS по 16 КиБ).
const WRITE_BATCH_BYTES: usize = 64 * 1024;
/// Очередь отправки, сообщений.
const SEND_QUEUE_LEN: usize = 256;
const READ_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum FrameKind {
    Ready = 0x01,
    Data = 0x10,
    Abort = 0x7f,
}

impl FrameKind {
    fn from_u8(v: u8) -> Option<Self> {
        [Self::Ready, Self::Data, Self::Abort]
            .into_iter()
            .find(|k| *k as u8 == v)
    }
}

pub(crate) fn encode_frame(kind: FrameKind, data: &[u8], out: &mut Vec<u8>) {
    out.push(kind as u8);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn abort_reason(reason: &str) -> &[u8] {
    let bytes = reason.as_bytes();
    &bytes[..bytes.len().min(MAX_REASON_LEN)]
}

/// Записать один кадр и протолкнуть его в сеть.
pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    kind: FrameKind,
    data: &[u8],
) -> Result<(), Error> {
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + data.len());
    encode_frame(kind, data, &mut out);
    w.write_all(&out).await.map_err(io_error)?;
    w.flush().await.map_err(io_error)
}

/// Отказ собеседнику: кадр Abort с причиной и `close_notify`.
pub(crate) async fn abort_stream(stream: &mut Stream, reason: &str) {
    let _ = write_frame(stream, FrameKind::Abort, abort_reason(reason)).await;
    let _ = stream.shutdown().await;
}

/// Прочитать один кадр. `Ok(None)` — поток кончился на границе кадров.
pub(crate) async fn read_frame<R: AsyncBufRead + Unpin>(
    r: &mut R,
    payload: &mut Vec<u8>,
) -> Result<Option<FrameKind>, Error> {
    if r.fill_buf().await.map_err(io_error)?.is_empty() {
        return Ok(None);
    }
    let mut header = [0u8; FRAME_HEADER_LEN];
    r.read_exact(&mut header).await.map_err(mid_frame)?;
    let kind = FrameKind::from_u8(header[0])
        .ok_or_else(|| Error::Malformed(format!("unknown frame type 0x{:02x}", header[0])))?;
    let len = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
    if len > MAX_FRAME_PAYLOAD {
        return Err(Error::Malformed(format!(
            "frame of {len} bytes is too long"
        )));
    }
    payload.resize(len, 0);
    r.read_exact(payload).await.map_err(mid_frame)?;
    Ok(Some(kind))
}

fn peer_alert(payload: &[u8]) -> Error {
    Error::PeerAlert(String::from_utf8_lossy(payload).into_owned())
}

fn truncated() -> Error {
    Error::Tls("connection closed without TLS close_notify (truncated)".into())
}

/// Ошибка ввода-вывода TLS. Сборки OpenSSL, которые сами сообщают об обрыве
/// без `close_notify`, дают ту же ошибку, что и проверка в [`TlsReceiver`].
pub(crate) fn io_error(e: std::io::Error) -> Error {
    if e.to_string().contains("unexpected eof") {
        truncated()
    } else {
        Error::Io(e)
    }
}

fn mid_frame(e: std::io::Error) -> Error {
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        Error::Malformed("connection closed in the middle of a frame".into())
    } else {
        io_error(e)
    }
}

fn session_closed() -> Error {
    Error::Other("session is closed".into())
}

enum Command {
    Data(Vec<u8>),
    /// Отправить очередь и `close_notify`.
    Close(oneshot::Sender<Result<(), Error>>),
    /// Кадр Abort и `close_notify`; очередь отбрасывается.
    Abort(String, oneshot::Sender<()>),
}

struct Shared {
    /// Закрыта с нашей стороны (или упала запись).
    closed: AtomicBool,
    /// Сообщения из очереди больше не отправлять (abort).
    discard: AtomicBool,
}

/// Отправляющая половина. Клоны разделяют одну очередь и одну задачу записи.
#[derive(Clone)]
pub struct TlsSender {
    tx: mpsc::Sender<Command>,
    shared: Arc<Shared>,
}

impl TlsSender {
    pub(crate) fn spawn(stream: WriteHalf) -> Self {
        let (tx, rx) = mpsc::channel(SEND_QUEUE_LEN);
        let shared = Arc::new(Shared {
            closed: AtomicBool::new(false),
            discard: AtomicBool::new(false),
        });
        tokio::spawn(write_task(stream, rx, shared.clone()));
        Self { tx, shared }
    }

    pub async fn send(&self, data: impl Into<Vec<u8>>) -> Result<(), Error> {
        let data = data.into();
        if data.len() > MAX_MESSAGE_LEN {
            return Err(Error::Other(format!(
                "message of {} bytes is too long",
                data.len()
            )));
        }
        if self.is_closed() {
            return Err(session_closed());
        }
        self.tx
            .send(Command::Data(data))
            .await
            .map_err(|_| session_closed())
    }

    /// Штатное завершение: отправить очередь и `close_notify`.
    pub async fn close(&self) -> Result<(), Error> {
        if self.shared.closed.swap(true, Ordering::SeqCst) {
            return Err(session_closed());
        }
        let (reply, done) = oneshot::channel();
        self.tx
            .send(Command::Close(reply))
            .await
            .map_err(|_| session_closed())?;
        done.await.unwrap_or_else(|_| Err(session_closed()))
    }

    /// Разрыв из-за ошибки: кадр Abort с причиной и `close_notify`.
    /// Сообщения, ещё стоящие в очереди, отбрасываются.
    pub async fn abort(&self, reason: &str) {
        if self.shared.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.shared.discard.store(true, Ordering::SeqCst);
        let (reply, done) = oneshot::channel();
        if self
            .tx
            .send(Command::Abort(reason.to_owned(), reply))
            .await
            .is_ok()
        {
            let _ = done.await;
        }
    }

    /// Ответ на закрытие собеседником: свой `close_notify`.
    pub async fn shutdown(&self) {
        let _ = self.close().await;
    }

    /// Закрыта ли сессия с нашей стороны (или упала запись в сокет).
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::SeqCst)
    }
}

/// Задача записи: собирает подряд стоящие сообщения в одну запись в поток TLS.
async fn write_task(mut stream: WriteHalf, mut rx: mpsc::Receiver<Command>, shared: Arc<Shared>) {
    let mut out = Vec::new();
    let mut next = rx.recv().await;
    while let Some(command) = next.take() {
        match command {
            Command::Data(data) => {
                if !shared.discard.load(Ordering::SeqCst) {
                    encode_frame(FrameKind::Data, &data, &mut out);
                }
                // Пока очередь не пуста и пачка не набрана — дописывать в неё.
                if out.len() < WRITE_BATCH_BYTES
                    && let Ok(command) = rx.try_recv()
                {
                    next = Some(command);
                    continue;
                }
                if !out.is_empty() {
                    let written = async {
                        stream.write_all(&out).await?;
                        stream.flush().await
                    };
                    if written.await.is_err() {
                        break;
                    }
                    out.clear();
                }
            }
            Command::Close(reply) => {
                let mut result = Ok(());
                if !out.is_empty() {
                    result = stream.write_all(&out).await.map_err(io_error);
                }
                if result.is_ok() {
                    result = stream.shutdown().await.map_err(io_error);
                }
                let _ = reply.send(result);
                break;
            }
            Command::Abort(reason, reply) => {
                let _ = write_frame(&mut stream, FrameKind::Abort, abort_reason(&reason)).await;
                let _ = stream.shutdown().await;
                let _ = reply.send(());
                break;
            }
        }
        next = rx.recv().await;
    }
    // Запись закончена (или сломалась): новые сообщения не принимаются.
    shared.closed.store(true, Ordering::SeqCst);
    rx.close();
}

/// Принимающая половина.
pub struct TlsReceiver {
    reader: BufReader<ReadHalf>,
    buf: Vec<u8>,
    /// Собеседник уже закрыл сессию.
    finished: bool,
}

impl TlsReceiver {
    pub(crate) fn new(stream: ReadHalf) -> Self {
        Self {
            reader: BufReader::with_capacity(READ_BUFFER_BYTES, stream),
            buf: Vec::new(),
            finished: false,
        }
    }

    /// Следующее сообщение. Оно лежит во внутреннем буфере и действительно до
    /// следующего вызова.
    pub async fn receive(&mut self) -> Result<Incoming<'_>, Error> {
        if self.finished {
            return Err(Error::ConnectionClosed);
        }
        match read_frame(&mut self.reader, &mut self.buf).await {
            Ok(Some(FrameKind::Data)) => Ok(Incoming::Message(&self.buf)),
            Ok(Some(FrameKind::Abort)) => {
                self.finished = true;
                Err(peer_alert(&self.buf))
            }
            Ok(Some(FrameKind::Ready)) => {
                self.finished = true;
                Err(Error::Unexpected("Ready frame after handshake".into()))
            }
            Ok(None) => {
                self.finished = true;
                if self.reader.get_ref().close_notify_received() {
                    Ok(Incoming::Closed)
                } else {
                    Err(truncated())
                }
            }
            Err(e) => {
                self.finished = true;
                Err(e)
            }
        }
    }
}

/// Разбор кадра рукопожатия: Ready, отказ собеседника или ошибка.
pub(crate) async fn expect_ready<R: AsyncRead + Unpin>(r: &mut R) -> Result<(), Error> {
    // Без буферизации: после Ready поток переходит к получателю сессии,
    // и прочитанное сверх кадра не должно потеряться.
    let mut header = [0u8; FRAME_HEADER_LEN];
    match r.read(&mut header[..1]).await.map_err(io_error)? {
        0 => return Err(Error::ConnectionClosed),
        _ => r.read_exact(&mut header[1..]).await.map_err(mid_frame)?,
    };
    let len = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
    match FrameKind::from_u8(header[0]) {
        Some(FrameKind::Ready) if len == 0 => Ok(()),
        Some(FrameKind::Abort) if len <= MAX_REASON_LEN => {
            let mut reason = vec![0u8; len];
            r.read_exact(&mut reason).await.map_err(mid_frame)?;
            Err(peer_alert(&reason))
        }
        _ => Err(Error::Unexpected(format!(
            "expected Ready frame, got type 0x{:02x} of {len} bytes",
            header[0]
        ))),
    }
}
