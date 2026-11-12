//! Общая часть защищённого чата: криптографическое ядро на трейтах,
//! формат сообщений, рукопожатие, уровень записей, ключи и доверие.

mod codec;
pub mod console;
pub mod crypto;
mod error;
pub mod frame;
pub mod handshake;
pub mod hello;
mod identity;
mod known_peers;
pub mod record;
mod sender;
mod session;
pub mod trust;

pub use error::Error;
pub use identity::Identity;
pub use known_peers::KnownPeers;
pub use sender::{MAX_MESSAGE_LEN, SEND_QUEUE_LEN, SessionSender, WRITE_BATCH_BYTES};
pub use session::{Incoming, Role, SecureSession, SessionInfo, SessionReceiver};
