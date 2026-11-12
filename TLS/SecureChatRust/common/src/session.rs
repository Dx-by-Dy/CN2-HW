//! Установленная сессия: отправка и приём сообщений по защищённому каналу.
//!
//! Отправка — в [`crate::SessionSender`] (быстрый путь и очередь с пакетной записью).
//! Приём идёт напрямую: кадр читается в буфер получателя и расшифровывается в нём.

use std::net::SocketAddr;

use tokio::io::BufReader;
use tokio::net::tcp::OwnedReadHalf;

use crate::Error;
use crate::crypto::SuiteId;
use crate::frame::{Frame, FrameKind, read_frame_into};
use crate::record::{ContentType, RecordOpener};
use crate::sender::SessionSender;

/// Длина случайного сообщения каждой стороны.
pub const RANDOM_LEN: usize = 32;
/// Идентификатор сессии: случайные сообщения клиента и сервера.
pub const SESSION_ID_LEN: usize = 2 * RANDOM_LEN;
/// Размер буфера чтения: много кадров за один системный вызов.
pub const READ_BUFFER_BYTES: usize = 64 * 1024;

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
