use std::io;

/// Ошибки протокола; любая из них приводит к разрыву соединения.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("connection closed by peer")]
    ConnectionClosed,
    #[error("malformed message: {0}")]
    Malformed(String),
    #[error("unexpected message: {0}")]
    Unexpected(String),
    #[error("protocol version {0} is not supported")]
    UnsupportedVersion(u8),
    #[error("cipher suite {0} is not supported")]
    UnsupportedSuite(u8),
    #[error("MAC verification failed (message was modified or keys differ)")]
    BadMac,
    #[error("signature verification failed")]
    BadSignature,
    #[error("unexpected record sequence number: expected {expected}, got {got}")]
    BadSequence { expected: u64, got: u64 },
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("peer '{0}' is not trusted")]
    Untrusted(String),
    #[error("invalid user name '{0}': use 1-32 characters [A-Za-z0-9_.-]")]
    InvalidName(String),
    #[error("peer aborted the connection: {0}")]
    PeerAlert(String),
    #[error("key file error: {0}")]
    KeyFile(String),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("OpenSSL error: {0}")]
    OpenSsl(#[from] openssl::error::ErrorStack),
    #[error("{0}")]
    Other(String),
}

impl Error {
    /// Нужно ли сообщить собеседнику о причине разрыва.
    pub(crate) fn should_alert(&self) -> bool {
        !matches!(
            self,
            Error::Io(_) | Error::ConnectionClosed | Error::PeerAlert(_) | Error::Tls(_)
        )
    }
}
