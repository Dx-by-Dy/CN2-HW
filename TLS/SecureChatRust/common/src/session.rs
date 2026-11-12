//! Установленная сессия: отправка и приём сообщений по защищённому каналу.

use std::io::{BufReader, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};

use crate::Error;
use crate::crypto::{CipherSuite, SuiteId};
use crate::frame::{Frame, FrameKind, read_frame_into};
use crate::record::{ContentType, RecordProtection};

/// Длина случайного сообщения каждой стороны.
pub const RANDOM_LEN: usize = 32;
/// Идентификатор сессии: случайные сообщения клиента и сервера.
pub const SESSION_ID_LEN: usize = 2 * RANDOM_LEN;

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

/// Что пришло от собеседника. Сообщение лежит во внутреннем буфере
/// получателя и действительно до следующего вызова `receive`.
#[derive(Debug, PartialEq, Eq)]
pub enum Incoming<'a> {
    Message(&'a [u8]),
    /// Собеседник штатно завершил сессию.
    Closed,
}

/// Отправляющая половина защищённого канала.
pub trait MessageSender: Send {
    fn send(&mut self, data: &[u8]) -> Result<(), Error>;
    /// Штатное завершение: уведомление собеседника и закрытие соединения.
    fn close(&mut self) -> Result<(), Error>;
    /// Разрыв из-за ошибки: открытое уведомление с причиной и закрытие.
    fn abort(&mut self, reason: &str);
    /// Закрытие соединения без уведомления (собеседник уже завершил сессию).
    fn shutdown(&mut self);
    /// Закрыта ли сессия с нашей стороны.
    fn is_closed(&self) -> bool;
}

/// Принимающая половина защищённого канала.
pub trait MessageReceiver: Send {
    fn receive(&mut self) -> Result<Incoming<'_>, Error>;
}

/// Сессия, разделённая на половины для работы из разных потоков.
pub struct SecureSession {
    pub info: SessionInfo,
    pub sender: Box<dyn MessageSender>,
    pub receiver: Box<dyn MessageReceiver>,
}

pub(crate) struct TcpSender<S: CipherSuite> {
    pub(crate) stream: TcpStream,
    pub(crate) protection: RecordProtection<S>,
    /// Переиспользуемый буфер кадра.
    pub(crate) buf: Vec<u8>,
    pub(crate) closed: bool,
}

impl<S: CipherSuite> TcpSender<S> {
    fn ensure_open(&self) -> Result<(), Error> {
        if self.closed {
            Err(Error::Other("session is closed".into()))
        } else {
            Ok(())
        }
    }
}

impl<S: CipherSuite> MessageSender for TcpSender<S> {
    fn send(&mut self, data: &[u8]) -> Result<(), Error> {
        self.ensure_open()?;
        self.protection
            .seal_frame(ContentType::Data, data, &mut self.buf)?;
        self.stream.write_all(&self.buf)?;
        Ok(())
    }

    fn close(&mut self) -> Result<(), Error> {
        self.ensure_open()?;
        self.closed = true;
        let result = self
            .protection
            .seal_frame(ContentType::Close, &[], &mut self.buf)
            .and_then(|()| Ok(self.stream.write_all(&self.buf)?));
        let _ = self.stream.shutdown(Shutdown::Both);
        result
    }

    fn abort(&mut self, reason: &str) {
        if !self.closed {
            self.closed = true;
            send_alert(&mut self.stream, reason);
            let _ = self.stream.shutdown(Shutdown::Both);
        }
    }

    fn shutdown(&mut self) {
        self.closed = true;
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    fn is_closed(&self) -> bool {
        self.closed
    }
}

pub(crate) struct TcpReceiver<S: CipherSuite> {
    pub(crate) reader: BufReader<TcpStream>,
    pub(crate) protection: RecordProtection<S>,
    /// Переиспользуемый буфер кадра; расшифровка выполняется в нём на месте.
    pub(crate) buf: Vec<u8>,
}

impl<S: CipherSuite> MessageReceiver for TcpReceiver<S> {
    fn receive(&mut self) -> Result<Incoming<'_>, Error> {
        let (kind, len) = read_frame_into(&mut self.reader, &mut self.buf)?;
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
        match self.protection.open_in_place(payload)? {
            (ContentType::Data, data) => Ok(Incoming::Message(data)),
            (ContentType::Close, _) => Ok(Incoming::Closed),
            (ContentType::Auth, _) => Err(Error::Unexpected(
                "authentication record after handshake".into(),
            )),
        }
    }
}

/// Отправка открытого уведомления об ошибке (без гарантии доставки).
pub(crate) fn send_alert(stream: &mut TcpStream, reason: &str) {
    let mut reason = reason.as_bytes().to_vec();
    reason.truncate(1024);
    let _ = Frame::new(FrameKind::Alert, reason).write_to(stream);
}

pub(crate) fn alert_error(payload: &[u8]) -> Error {
    Error::PeerAlert(String::from_utf8_lossy(payload).into_owned())
}
