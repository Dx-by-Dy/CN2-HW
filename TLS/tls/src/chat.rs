//! Транспорт чата: собственный протокол SecureChat или TLS 1.3.
//!
//! Приложения (`client`, `server`, `bench`) работают с сессией через
//! [`ChatSession`] и не зависят от того, какой протокол её установил.

use std::path::PathBuf;
use std::sync::Arc;

use common::crypto::SuiteId;
use common::handshake::{self, HandshakeContext};
use common::{Error, Identity, Incoming, SessionInfo, SessionReceiver, SessionSender};
use tokio::net::TcpStream;

use crate::context::TlsContext;
use crate::handshake as tls_handshake;
use crate::session::{TlsReceiver, TlsSender};

/// Протокол защищённого канала.
#[derive(Clone)]
pub enum Transport {
    SecureChat,
    Tls(Arc<TlsContext>),
}

/// Переменная окружения с файлом для секретов сессий TLS (NSS Key Log,
/// понимают Wireshark, curl, браузеры).
pub const KEYLOG_ENV: &str = "SSLKEYLOGFILE";

impl Transport {
    /// Транспорт приложения: TLS (секреты сессий — в `$SSLKEYLOGFILE`, если
    /// задан) или собственный протокол. Второе значение — файл секретов.
    pub fn new(tls: bool, identity: &Identity) -> Result<(Self, Option<PathBuf>), Error> {
        if !tls {
            return Ok((Self::SecureChat, None));
        }
        let keylog = std::env::var_os(KEYLOG_ENV)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let context = TlsContext::new(identity, keylog.as_deref())?;
        Ok((Self::Tls(Arc::new(context)), keylog))
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::SecureChat => "SecureChat",
            Self::Tls(_) => "TLS 1.3 (OpenSSL)",
        }
    }

    /// Рукопожатие со стороны клиента.
    pub async fn connect(
        &self,
        stream: TcpStream,
        suite: SuiteId,
        ctx: &HandshakeContext<'_>,
    ) -> Result<ChatSession, Error> {
        Ok(match self {
            Self::SecureChat => handshake::connect(stream, suite, ctx).await?.into(),
            Self::Tls(tls) => tls_handshake::connect(stream, suite, tls, ctx)
                .await?
                .into(),
        })
    }

    /// Рукопожатие со стороны сервера.
    pub async fn accept(
        &self,
        stream: TcpStream,
        ctx: &HandshakeContext<'_>,
    ) -> Result<ChatSession, Error> {
        Ok(match self {
            Self::SecureChat => handshake::accept(stream, ctx).await?.into(),
            Self::Tls(tls) => tls_handshake::accept(stream, tls, ctx).await?.into(),
        })
    }
}

/// Установленная сессия любого протокола.
pub struct ChatSession {
    pub info: SessionInfo,
    pub sender: ChatSender,
    pub receiver: ChatReceiver,
}

impl From<common::SecureSession> for ChatSession {
    fn from(s: common::SecureSession) -> Self {
        Self {
            info: s.info,
            sender: ChatSender::SecureChat(s.sender),
            receiver: ChatReceiver::SecureChat(s.receiver),
        }
    }
}

impl From<tls_handshake::TlsSession> for ChatSession {
    fn from(s: tls_handshake::TlsSession) -> Self {
        Self {
            info: s.info,
            sender: ChatSender::Tls(s.sender),
            receiver: ChatReceiver::Tls(s.receiver),
        }
    }
}

/// Отправляющая половина (клонируется).
#[derive(Clone)]
pub enum ChatSender {
    SecureChat(SessionSender),
    Tls(TlsSender),
}

impl ChatSender {
    pub async fn send(&self, data: impl Into<Vec<u8>>) -> Result<(), Error> {
        match self {
            Self::SecureChat(s) => s.send(data).await,
            Self::Tls(s) => s.send(data).await,
        }
    }

    /// Штатное завершение сессии.
    pub async fn close(&self) -> Result<(), Error> {
        match self {
            Self::SecureChat(s) => s.close().await,
            Self::Tls(s) => s.close().await,
        }
    }

    /// Разрыв с причиной.
    pub async fn abort(&self, reason: &str) {
        match self {
            Self::SecureChat(s) => s.abort(reason).await,
            Self::Tls(s) => s.abort(reason).await,
        }
    }

    /// Закрытие в ответ на завершение сессии собеседником.
    pub async fn shutdown(&self) {
        match self {
            Self::SecureChat(s) => s.shutdown().await,
            Self::Tls(s) => s.shutdown().await,
        }
    }

    pub fn is_closed(&self) -> bool {
        match self {
            Self::SecureChat(s) => s.is_closed(),
            Self::Tls(s) => s.is_closed(),
        }
    }
}

/// Принимающая половина.
pub enum ChatReceiver {
    SecureChat(SessionReceiver),
    Tls(TlsReceiver),
}

impl ChatReceiver {
    pub async fn receive(&mut self) -> Result<Incoming<'_>, Error> {
        match self {
            Self::SecureChat(r) => r.receive().await,
            Self::Tls(r) => r.receive().await,
        }
    }
}
