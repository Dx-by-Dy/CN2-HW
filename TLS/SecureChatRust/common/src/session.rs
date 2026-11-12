//! Установленная сессия: отправка и приём сообщений по защищённому каналу.
//!
//! Отправка идёт через канал в задачу записи. Задача забирает всё, что
//! накопилось в канале, запечатывает записи подряд в один буфер и отправляет
//! его одним системным вызовом. Одиночное сообщение уходит сразу, а под нагрузкой
//! записи сами собираются в пакеты (до [`WRITE_BATCH_BYTES`]).
//!
//! Приём идёт напрямую: кадр читается в буфер получателя и расшифровывается в нём.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{mpsc, oneshot};

use crate::Error;
use crate::crypto::SuiteId;
use crate::frame::{Frame, FrameKind, MAX_FRAME_PAYLOAD, read_frame_into};
use crate::record::{ContentType, RECORD_HEADER_LEN, RecordOpener, RecordSealer};

/// Длина случайного сообщения каждой стороны.
pub const RANDOM_LEN: usize = 32;
/// Идентификатор сессии: случайные сообщения клиента и сервера.
pub const SESSION_ID_LEN: usize = 2 * RANDOM_LEN;
/// Сколько байт задача записи набирает в один системный вызов.
pub const WRITE_BATCH_BYTES: usize = 64 * 1024;
/// Размер буфера чтения: много кадров за один системный вызов.
pub const READ_BUFFER_BYTES: usize = 64 * 1024;
/// Ёмкость очереди отправки (сообщений); при заполнении `send` ждёт.
pub const SEND_QUEUE_LEN: usize = 1024;
/// Наибольшая длина сообщения (с запасом на заголовок записи и имитовставку).
pub const MAX_MESSAGE_LEN: usize = MAX_FRAME_PAYLOAD - RECORD_HEADER_LEN - 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

/// Параметры установленной сессии.
#[derive(Clone, Debug)]
pub struct SessionInfo {
    pub role: Role,
    pub peer_name: String,
    pub peer_public_key: Box<[u8]>,
    pub peer_addr: SocketAddr,
    pub suite: SuiteId,
    /// Случайное сообщение клиента ‖ случайное сообщение сервера.
    pub session_id: [u8; SESSION_ID_LEN],
}

impl SessionInfo {
    /// Короткая запись идентификатора сессии для журнала.
    pub fn short_id(&self) -> String {
        hex::encode(&self.session_id[..8])
    }

    /// Описание сессии для журнала.
    pub fn summary(&self) -> String {
        format!(
            "peer '{}' at {}, session id {}..., suite {}",
            self.peer_name,
            self.peer_addr,
            self.short_id(),
            self.suite
        )
    }
}

/// Сессия: параметры, отправитель (можно клонировать) и получатель.
pub struct SecureSession {
    pub info: SessionInfo,
    pub sender: SessionSender,
    pub receiver: SessionReceiver,
}

enum Command {
    Data(Vec<u8>),
    /// Штатное закрытие: запись Close, затем закрытие передачи.
    Close(oneshot::Sender<Result<(), Error>>),
    /// Разрыв из-за ошибки: открытый кадр Alert, затем закрытие передачи.
    Abort(String, oneshot::Sender<()>),
    /// Закрытие передачи без уведомления.
    Shutdown,
}

/// Отправляющая половина. Клоны разделяют одну очередь и одну задачу записи.
#[derive(Clone)]
pub struct SessionSender {
    tx: mpsc::Sender<Command>,
    closed: Arc<AtomicBool>,
}

fn session_closed() -> Error {
    Error::Other("session is closed".into())
}

impl SessionSender {
    pub(crate) fn spawn(writer: OwnedWriteHalf, sealer: Box<dyn RecordSealer>) -> Self {
        let (tx, rx) = mpsc::channel(SEND_QUEUE_LEN);
        let closed = Arc::new(AtomicBool::new(false));
        tokio::spawn(write_task(writer, sealer, rx, closed.clone()));
        Self { tx, closed }
    }

    /// Поставить сообщение в очередь отправки; ждёт, только если очередь полна.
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

    /// Штатное завершение: дождаться отправки очереди и уведомления собеседника.
    pub async fn close(&self) -> Result<(), Error> {
        if self.closed.swap(true, Ordering::SeqCst) {
            return Err(session_closed());
        }
        let (ack, done) = oneshot::channel();
        self.tx
            .send(Command::Close(ack))
            .await
            .map_err(|_| session_closed())?;
        done.await.unwrap_or_else(|_| Err(session_closed()))
    }

    /// Разрыв из-за ошибки: открытое уведомление с причиной и закрытие.
    pub async fn abort(&self, reason: &str) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let (ack, done) = oneshot::channel();
        if self
            .tx
            .send(Command::Abort(reason.to_owned(), ack))
            .await
            .is_ok()
        {
            let _ = done.await;
        }
    }

    /// Закрытие без уведомления (собеседник уже завершил сессию).
    pub async fn shutdown(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            let _ = self.tx.send(Command::Shutdown).await;
        }
    }

    /// Закрыта ли сессия с нашей стороны (или упала запись в сокет).
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}

/// Задача записи: пакетная отправка всего, что накопилось в очереди.
async fn write_task(
    mut writer: OwnedWriteHalf,
    mut sealer: Box<dyn RecordSealer>,
    mut rx: mpsc::Receiver<Command>,
    closed: Arc<AtomicBool>,
) {
    let mut out = Vec::with_capacity(2 * WRITE_BATCH_BYTES);
    // Если все отправители удалены, сессия брошена: просто закрываем передачу.
    while let Some(first) = rx.recv().await {
        let mut next = Some(first);
        let mut finish = None;
        while let Some(cmd) = next.take() {
            match cmd {
                Command::Data(data) => {
                    if let Err(e) = sealer.seal_frame(ContentType::Data, &data, &mut out) {
                        out.clear();
                        Frame::new(FrameKind::Alert, e.to_string().into_bytes())
                            .encode_into(&mut out);
                        finish = Some(Finish::Failed);
                        break;
                    }
                }
                Command::Close(ack) => {
                    let sealed = sealer.seal_frame(ContentType::Close, &[], &mut out);
                    finish = Some(Finish::Close(ack, sealed));
                    break;
                }
                Command::Abort(reason, ack) => {
                    alert_frame(&reason).encode_into(&mut out);
                    finish = Some(Finish::Abort(ack));
                    break;
                }
                Command::Shutdown => {
                    finish = Some(Finish::Failed);
                    break;
                }
            }
            if out.len() >= WRITE_BATCH_BYTES {
                break;
            }
            next = rx.try_recv().ok();
        }

        let written = if out.is_empty() {
            Ok(())
        } else {
            writer.write_all(&out).await
        };
        out.clear();
        if let Err(e) = written {
            closed.store(true, Ordering::SeqCst);
            if let Some(Finish::Close(ack, _)) = finish {
                let _ = ack.send(Err(e.into()));
            }
            return;
        }
        if let Some(finish) = finish {
            closed.store(true, Ordering::SeqCst);
            let _ = writer.shutdown().await;
            match finish {
                Finish::Close(ack, sealed) => {
                    let _ = ack.send(sealed);
                }
                Finish::Abort(ack) => {
                    let _ = ack.send(());
                }
                Finish::Failed => {}
            }
            return;
        }
    }
    let _ = writer.shutdown().await;
}

enum Finish {
    Close(oneshot::Sender<Result<(), Error>>, Result<(), Error>),
    Abort(oneshot::Sender<()>),
    Failed,
}

/// Что пришло от собеседника. Сообщение лежит во внутреннем буфере
/// получателя и действительно до следующего вызова `receive`.
#[derive(Debug, PartialEq, Eq)]
pub enum Incoming<'a> {
    Message(&'a [u8]),
    /// Собеседник штатно завершил сессию.
    Closed,
}

/// Принимающая половина: чтение и расшифровка на месте, без копирования.
pub struct SessionReceiver {
    reader: BufReader<OwnedReadHalf>,
    opener: Box<dyn RecordOpener>,
    buf: Vec<u8>,
}

impl SessionReceiver {
    pub(crate) fn new(reader: BufReader<OwnedReadHalf>, opener: Box<dyn RecordOpener>) -> Self {
        Self {
            reader,
            opener,
            buf: Vec::new(),
        }
    }

    pub async fn receive(&mut self) -> Result<Incoming<'_>, Error> {
        let (kind, len) = read_frame_into(&mut self.reader, &mut self.buf).await?;
        let payload = &mut self.buf[..len];
        match kind {
            FrameKind::Record => {}
            FrameKind::Alert => return Err(alert_error(payload)),
            other => {
                return Err(Error::Unexpected(format!(
                    "{} after handshake",
                    other.name()
                )));
            }
        }
        match self.opener.open_in_place(payload)? {
            (ContentType::Data, data) => Ok(Incoming::Message(data)),
            (ContentType::Close, _) => Ok(Incoming::Closed),
            (ContentType::Auth, _) => Err(Error::Unexpected(
                "authentication record after handshake".into(),
            )),
        }
    }
}

/// Открытое уведомление об ошибке (причина обрезается до 1 КиБ).
pub(crate) fn alert_frame(reason: &str) -> Frame {
    let mut reason = reason.as_bytes().to_vec();
    reason.truncate(1024);
    Frame::new(FrameKind::Alert, reason)
}

pub(crate) fn alert_error(payload: &[u8]) -> Error {
    Error::PeerAlert(String::from_utf8_lossy(payload).into_owned())
}
