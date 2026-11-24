//! Общая часть защищённого чата: криптографическое ядро на трейтах,
//! формат сообщений, рукопожатие, уровень записей, хранение ключей и доверие.

mod codec;
pub mod console;
pub mod crypto;
mod error;
pub mod frame;
pub mod handshake;
pub mod hello;
mod identity;
pub mod keystore;
mod known_peers;
mod parallel;
pub mod record;
mod sender;
mod session;
pub mod trust;
pub mod tuning;

pub use error::Error;
pub use identity::Identity;
pub use known_peers::KnownPeers;
pub use sender::{MAX_MESSAGE_LEN, SessionSender};
pub use session::{
    Incoming, RANDOM_LEN, Role, SESSION_ID_LEN, SecureSession, SessionInfo, SessionReceiver,
};
pub use tuning::Tuning;
