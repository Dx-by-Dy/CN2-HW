//! Настройки OpenSSL для чата: один контекст сервера и по контексту клиента
//! на каждый обмен ключами.
//!
//! - только TLS 1.3, набор шифров `TLS_AES_256_GCM_SHA384` (AES-256 по заданию);
//! - подпись только Ed25519: сертификат пользователя — его ключ Ed25519;
//! - взаимная аутентификация: сервер требует сертификат клиента;
//! - обмен ключами — группы TLS: `x25519`, `MLKEM768`, `X25519MLKEM768`.
//!   Сервер принимает любую из трёх, клиент предлагает одну выбранную;
//! - без возобновления сессий (тикетов): каждое соединение проходит полное
//!   рукопожатие с подписями обеих сторон.
//!
//! Удостоверяющего центра нет, поэтому проверка цепочки X.509 в OpenSSL
//! отключена: решение о доверии принимается после рукопожатия по имени и
//! ключу (TOFU, как для собственного протокола). Владение закрытым ключом
//! сертификата OpenSSL проверяет всё равно — по подписи CertificateVerify.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};

use common::crypto::SuiteId;
use common::keystore::pem;
use common::{Error, Identity};
use openssl::pkey::{PKey, Private};
use openssl::ssl::{
    SslContext, SslContextBuilder, SslMethod, SslOptions, SslSessionCacheMode, SslVerifyMode,
    SslVersion,
};
use openssl::x509::X509;

pub(crate) const CIPHER_SUITE: &str = "TLS_AES_256_GCM_SHA384";
// SSL_OP_NO_{TX,RX}_CERTIFICATE_COMPRESSION (OpenSSL 3.2+), в `openssl-sys` их нет.
const NO_TX_CERTIFICATE_COMPRESSION: u64 = 1 << 32;
const NO_RX_CERTIFICATE_COMPRESSION: u64 = 1 << 33;
const SIGNATURE_ALGORITHMS: &str = "ed25519";

/// Группа TLS для обмена ключами (имя в OpenSSL).
pub fn group_name(suite: SuiteId) -> &'static str {
    match suite {
        SuiteId::X25519 => "X25519",
        SuiteId::MlKem768 => "MLKEM768",
        SuiteId::HybridX25519MlKem768 => "X25519MLKEM768",
    }
}

/// Обмен ключами по имени договорённой группы.
pub fn suite_of_group(name: &str) -> Option<SuiteId> {
    SuiteId::ALL
        .into_iter()
        .find(|&s| group_name(s).eq_ignore_ascii_case(name))
}

/// Контексты OpenSSL пользователя.
pub struct TlsContext {
    server: SslContext,
    clients: Vec<(SuiteId, SslContext)>,
}

impl TlsContext {
    /// Контексты для личности пользователя. `keylog` — файл для секретов
    /// сессий в формате NSS Key Log (для расшифровки трафика в Wireshark).
    pub fn new(identity: &Identity, keylog: Option<&Path>) -> Result<Self, Error> {
        let (key, cert) = pem::credentials(identity)?;
        let keylog = match keylog {
            Some(path) => {
                let file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .map_err(|e| Error::Other(format!("cannot open {}: {e}", path.display())))?;
                Some(Arc::new(Mutex::new(file)))
            }
            None => None,
        };
        let build = |groups: &str| -> Result<SslContext, Error> {
            let mut b = builder(&key, &cert, groups)?;
            if let Some(file) = &keylog {
                let file = file.clone();
                b.set_keylog_callback(move |_, line| write_keylog(&file, line));
            }
            Ok(b.build())
        };
        // Сервер принимает любую группу; порядок — предпочтение сервера.
        let server_groups = [
            SuiteId::HybridX25519MlKem768,
            SuiteId::X25519,
            SuiteId::MlKem768,
        ]
        .map(group_name)
        .join(":");
        Ok(Self {
            server: build(&server_groups)?,
            clients: SuiteId::ALL
                .into_iter()
                .map(|s| Ok((s, build(group_name(s))?)))
                .collect::<Result<_, Error>>()?,
        })
    }

    pub(crate) fn server(&self) -> &SslContext {
        &self.server
    }

    pub(crate) fn client(&self, suite: SuiteId) -> &SslContext {
        &self
            .clients
            .iter()
            .find(|(s, _)| *s == suite)
            .expect("a client context for every suite")
            .1
    }
}

fn builder(key: &PKey<Private>, cert: &X509, groups: &str) -> Result<SslContextBuilder, Error> {
    let mut b = SslContextBuilder::new(SslMethod::tls())?;
    b.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    b.set_max_proto_version(Some(SslVersion::TLS1_3))?;
    b.set_ciphersuites(CIPHER_SUITE)?;
    b.set_sigalgs_list(SIGNATURE_ALGORITHMS)?;
    b.set_groups_list(groups).map_err(|e| {
        Error::Tls(format!(
            "key exchange groups '{groups}' are not available: {e}"
        ))
    })?;
    b.set_private_key(key)?;
    b.set_certificate(cert)?;
    b.check_private_key()?;
    // Сертификат нужен от обеих сторон; цепочку не проверяем (см. описание модуля).
    b.set_verify_callback(
        SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
        |_preverified, _chain| true,
    );
    // Сжатие сертификата (RFC 8879, zlib) не нужно: сертификат меньше 500 байт,
    // а сжатие стоит времени на каждом рукопожатии и прячет его от Wireshark.
    b.set_options(SslOptions::from_bits_retain(
        NO_TX_CERTIFICATE_COMPRESSION | NO_RX_CERTIFICATE_COMPRESSION,
    ));
    b.set_num_tickets(0)?;
    b.set_session_cache_mode(SslSessionCacheMode::OFF);
    Ok(b)
}

fn write_keylog(file: &Mutex<File>, line: &str) {
    let mut file = file.lock().unwrap();
    let _ = writeln!(file, "{line}");
}
