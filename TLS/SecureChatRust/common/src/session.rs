//! Установленная сессия: отправка и приём сообщений по защищённому каналу.

use std::io::BufReader;
use std::net::{Shutdown, SocketAddr, TcpStream};

use crate::Error;
use crate::crypto::{CipherSuite, SuiteId};
use crate::frame::{Frame, FrameKind};
use crate::record::{ContentType, RecordProtection};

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
    pub peer_public_key: Vec<u8>,
    pub peer_addr: SocketAddr,
    pub suite: SuiteId,
    /// Случайное сообщение клиента ‖ случайное сообщение сервера.
    pub session_id: Vec<u8>,
}

impl SessionInfo {
    /// Короткая запись идентификатора сессии для журнала.
    pub fn short_id(&self) -> String {
        hex::encode(&self.session_id[..8.min(self.session_id.len())])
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

/// Что пришло от собеседника.
#[derive(Debug, PartialEq, Eq)]
pub enum Incoming {
    Message(Vec<u8>),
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
    fn receive(&mut self) -> Result<Incoming, Error>;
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
            .seal(ContentType::Data, data)?
            .write_to(&mut self.stream)
    }

    fn close(&mut self) -> Result<(), Error> {
        self.ensure_open()?;
        self.closed = true;
        let result = self
            .protection
            .seal(ContentType::Close, &[])
            .and_then(|f| f.write_to(&mut self.stream));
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
}

impl<S: CipherSuite> MessageReceiver for TcpReceiver<S> {
    fn receive(&mut self) -> Result<Incoming, Error> {
        let frame = Frame::read_from(&mut self.reader)?;
        if frame.kind == FrameKind::Alert {
            return Err(alert_error(&frame));
        }
        match self.protection.open(&frame)? {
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

pub(crate) fn alert_error(frame: &Frame) -> Error {
    Error::PeerAlert(String::from_utf8_lossy(&frame.payload).into_owned())
}
