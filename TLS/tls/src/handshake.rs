//! Установка сессии поверх TLS 1.3.
//!
//! ```text
//! Клиент                                                   Сервер
//! ClientHello(random_c, key_share группы)               ->
//!          <- ServerHello(random_s, key_share), {Certificate(bob),
//!             CertificateRequest, CertificateVerify, Finished}
//! {Certificate(alice), CertificateVerify, Finished}     ->
//! ---------------- TLS 1.3 завершён (OpenSSL) ----------------
//! проверка сертификата, доверие к ключу (TOFU)    проверка сертификата, доверие
//! [Ready]                                       <->                       [Ready]
//! идентификатор сессии = random_c ‖ random_s
//! ```
//!
//! CertificateVerify — подпись ключом сертификата хеша всего рукопожатия,
//! включая обе случайные величины и доли обмена ключами. Это то же, что
//! подписанные случайные сообщения собственного протокола: посредник не может
//! подменить доли, сохранив настоящие сертификаты.
//!
//! Решение о доверии требует ответа пользователя, а проверка в OpenSSL
//! синхронная, поэтому ключ проверяется после рукопожатия, а до сообщений
//! стороны обмениваются кадром Ready: данные пользователя идут только когда
//! обе стороны доверяют друг другу.

use std::ffi::{CStr, c_char};
use std::pin::Pin;

use common::crypto::{Ed25519, SignatureScheme};
use common::handshake::HandshakeContext;
use common::keystore::pem;
use common::trust::{PeerIdentity, fingerprint};
use common::{Error, Role, SESSION_ID_LEN, SessionInfo};
use foreign_types::ForeignTypeRef;
use openssl::ssl::{Ssl, SslRef};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;

use crate::context::{TlsContext, group_name, suite_of_group};
use crate::session::{
    FrameKind, Stream, TlsReceiver, TlsSender, abort_stream, expect_ready, write_frame,
};

/// Установленная сессия TLS.
pub struct TlsSession {
    pub info: SessionInfo,
    pub sender: TlsSender,
    pub receiver: TlsReceiver,
}

/// Рукопожатие со стороны клиента; `suite` выбирает группу обмена ключами.
pub async fn connect(
    stream: TcpStream,
    suite: common::crypto::SuiteId,
    tls: &TlsContext,
    ctx: &HandshakeContext<'_>,
) -> Result<TlsSession, Error> {
    ctx.observer.stage(&format!(
        "Starting TLS 1.3 handshake as '{}', offering key exchange group {}",
        ctx.identity.name(),
        group_name(suite)
    ));
    let stream = new_stream(stream, Ssl::new(tls.client(suite))?)?;
    establish(stream, Role::Client, ctx).await
}

/// Рукопожатие со стороны сервера; группу выбирает клиент.
pub async fn accept(
    stream: TcpStream,
    tls: &TlsContext,
    ctx: &HandshakeContext<'_>,
) -> Result<TlsSession, Error> {
    let stream = new_stream(stream, Ssl::new(tls.server())?)?;
    establish(stream, Role::Server, ctx).await
}

fn new_stream(stream: TcpStream, ssl: Ssl) -> Result<Stream, Error> {
    stream.set_nodelay(true)?;
    Ok(SslStream::new(ssl, stream)?)
}

async fn establish(
    mut stream: Stream,
    role: Role,
    ctx: &HandshakeContext<'_>,
) -> Result<TlsSession, Error> {
    let obs = ctx.observer;
    let handshake = match role {
        Role::Client => Pin::new(&mut stream).connect().await,
        Role::Server => Pin::new(&mut stream).accept().await,
    };
    handshake.map_err(|e| Error::Tls(format!("handshake failed: {e}")))?;
    let negotiated = Negotiated::of(stream.ssl())?;
    obs.stage(&format!(
        "TLS handshake complete: {}, cipher {}, key exchange group {}",
        negotiated.version, negotiated.cipher, negotiated.group
    ));

    match check_peer(&stream, ctx).await {
        Ok((name, key)) => {
            write_frame(&mut stream, FrameKind::Ready, &[]).await?;
            obs.stage("Peer trusted, sent Ready; waiting for the peer to trust us");
            expect_ready(&mut stream).await?;
            obs.stage(&format!("Peer '{name}' confirmed the session (Ready)"));
            let info = SessionInfo {
                role,
                peer_name: name,
                peer_public_key: key.into_boxed_slice(),
                peer_addr: stream.get_ref().peer_addr()?,
                suite: negotiated.suite,
                protocol: format!(
                    "{}, {} / {} / {}",
                    negotiated.version,
                    negotiated.group,
                    Ed25519::NAME,
                    negotiated.cipher
                ),
                session_id: session_id(stream.ssl()),
            };
            let (reader, writer) = crate::session::split(stream);
            Ok(TlsSession {
                info,
                sender: TlsSender::spawn(writer),
                receiver: TlsReceiver::new(reader),
            })
        }
        Err(e) => {
            abort_stream(&mut stream, &e.to_string()).await;
            Err(e)
        }
    }
}

/// Сертификат собеседника и решение о доверии к его ключу.
async fn check_peer(
    stream: &Stream,
    ctx: &HandshakeContext<'_>,
) -> Result<(String, Vec<u8>), Error> {
    let cert = stream
        .ssl()
        .peer_certificate()
        .ok_or_else(|| Error::Tls("peer did not present a certificate".into()))?;
    // Имя и ключ защищены подписью CertificateVerify (см. `certificate_identity`).
    let (name, key) = pem::certificate_identity(&cert)?;
    ctx.observer.stage(&format!(
        "Peer certificate: CN={name}, {} key; the peer proved possession of it (CertificateVerify)",
        Ed25519::NAME
    ));
    let outcome = ctx
        .verifier
        .verify(PeerIdentity {
            name: &name,
            algorithm: Ed25519::NAME,
            public_key: &key,
            addr: stream.get_ref().peer_addr()?,
        })
        .await?;
    ctx.observer.stage(&format!(
        "Peer '{name}' key {}: {}",
        fingerprint(&key),
        outcome.describe()
    ));
    Ok((name, key))
}

/// Идентификатор сессии: случайные величины ClientHello и ServerHello.
fn session_id(ssl: &SslRef) -> [u8; SESSION_ID_LEN] {
    let mut id = [0u8; SESSION_ID_LEN];
    let (client, server) = id.split_at_mut(SESSION_ID_LEN / 2);
    let n = ssl.client_random(client);
    let m = ssl.server_random(server);
    debug_assert_eq!((n, m), (SESSION_ID_LEN / 2, SESSION_ID_LEN / 2));
    id
}

/// Что договорились использовать стороны.
struct Negotiated {
    version: &'static str,
    cipher: &'static str,
    group: String,
    suite: common::crypto::SuiteId,
}

impl Negotiated {
    fn of(ssl: &SslRef) -> Result<Self, Error> {
        let cipher = ssl
            .current_cipher()
            .map(|c| c.name())
            .ok_or_else(|| Error::Tls("no cipher negotiated".into()))?;
        let group = negotiated_group(ssl)?;
        let suite = suite_of_group(&group)
            .ok_or_else(|| Error::Tls(format!("unexpected key exchange group {group}")))?;
        Ok(Self {
            version: ssl.version_str(),
            cipher,
            group,
            suite,
        })
    }
}

/// Имя группы обмена ключами (`SSL_get0_group_name`, OpenSSL 3.2+;
/// в `openssl` для Rust его нет).
fn negotiated_group(ssl: &SslRef) -> Result<String, Error> {
    unsafe extern "C" {
        fn SSL_get0_group_name(s: *const openssl_sys::SSL) -> *const c_char;
    }
    let name = unsafe { SSL_get0_group_name(ssl.as_ptr()) };
    if name.is_null() {
        return Err(Error::Tls("no key exchange group negotiated".into()));
    }
    Ok(unsafe { CStr::from_ptr(name) }
        .to_string_lossy()
        .into_owned())
}
