//! Задание 5: защищённый чат поверх TLS 1.3 (OpenSSL).
//!
//! Те же пользователи, ключи Ed25519 и доверие к ключам (TOFU), что и у
//! собственного протокола; рукопожатие, обмен ключами, подписи и шифрование
//! записей выполняет OpenSSL.

pub mod chat;
mod context;
pub mod handshake;
mod session;

pub use chat::{ChatReceiver, ChatSender, ChatSession, Transport};
pub use context::{TlsContext, group_name, suite_of_group};
pub use handshake::TlsSession;
pub use session::{TlsReceiver, TlsSender};
