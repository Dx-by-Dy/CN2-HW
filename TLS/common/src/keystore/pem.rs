//! Стандартный формат ключей на OpenSSL: PKCS#8 PEM под паролем и сертификат X.509.
//!
//! - `<ключ>` — `ENCRYPTED PRIVATE KEY` (RFC 5958 / RFC 8018): PBES2, пароль
//!   растягивается scrypt (N = 2^14, r = 8, p = 5 — вариант рекомендации OWASP,
//!   который укладывается в лимит памяти scrypt в OpenSSL по умолчанию),
//!   ключ шифруется AES-256-CBC. Читается `openssl pkey -in <ключ>`.
//! - `<ключ>.crt` — самоподписанный сертификат: имя пользователя в CN, открытый
//!   ключ Ed25519. Подпись сертификата его же ключом защищает имя от подмены.
//!   Удостоверяющего центра нет: доверие к ключу решает пользователь (TOFU).
//!
//! Подходят и ключи, созданные самим OpenSSL:
//! `openssl genpkey -algorithm ed25519 -aes-256-cbc -out alice.pem` и
//! `openssl req -new -x509 -key alice.pem -subj /CN=alice -days 3650 -out alice.pem.crt`.

use std::ffi::{c_char, c_int, c_uchar};
use std::path::{Path, PathBuf};
use std::ptr;

use foreign_types::ForeignTypeRef;
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, PKeyRef, Private};
use openssl::x509::extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage};
use openssl::x509::{X509, X509NameBuilder, X509Ref};

use super::{KeyFormat, KeyStore, ensure_absent, name_mismatch, read_file, with_suffix, write_new};
use crate::crypto::{Ed25519, SignatureScheme, random_bytes};
use crate::hello::validate_name;
use crate::{Error, Identity};

pub(super) const ENCRYPTED_HEADER: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----";
pub(super) const PLAIN_HEADER: &str = "-----BEGIN PRIVATE KEY-----";
const ENCRYPTED_FOOTER: &str = "-----END ENCRYPTED PRIVATE KEY-----";

const SCRYPT_LOG_N: u32 = 14;
const SCRYPT_R: u64 = 8;
const SCRYPT_P: u64 = 5;
const SALT_LEN: usize = 16;
/// Срок действия сертификата. Сроки не проверяются (доверие — по ключу),
/// но поле в X.509 обязательно.
const CERT_DAYS: u32 = 3650;

/// Формат `pem`.
pub struct PemStore;

impl KeyStore for PemStore {
    fn format(&self) -> KeyFormat {
        KeyFormat::Pem
    }

    fn public_path(&self, private_path: &Path) -> PathBuf {
        with_suffix(private_path, ".crt")
    }

    fn save(&self, identity: &Identity, private_path: &Path, password: &str) -> Result<(), Error> {
        let cert_path = self.public_path(private_path);
        ensure_absent(&[private_path, &cert_path])?;
        let (key, cert) = credentials(identity)?;
        write_new(
            private_path,
            encrypt_pkcs8(&key, password)?.as_bytes(),
            true,
        )?;
        write_new(&cert_path, &cert.to_pem()?, false)
    }

    fn load(&self, name: &str, private_path: &Path, password: &str) -> Result<Identity, Error> {
        validate_name(name)?;
        let pem = read_file(private_path)?;
        // Ключ без шифрования OpenSSL прочитал бы при любом пароле.
        if !pem.starts_with(ENCRYPTED_HEADER.as_bytes()) {
            return Err(Error::KeyFile(format!(
                "{} is not an encrypted PKCS#8 private key",
                private_path.display()
            )));
        }
        let key = PKey::private_key_from_pem_passphrase(&pem, password.as_bytes())
            .map_err(|_| Error::KeyFile("wrong password or corrupted private key file".into()))?;
        if key.id() != Id::ED25519 {
            return Err(Error::KeyFile(format!(
                "key algorithm is not {}",
                Ed25519::NAME
            )));
        }
        let secret = zeroize::Zeroizing::new(key.raw_private_key()?);
        let identity = Identity::from_signing_key(name, Ed25519::decode_signing_key(&secret)?)?;

        let cert_path = self.public_path(private_path);
        let cert = X509::from_pem(&read_file(&cert_path)?).map_err(|_| {
            Error::KeyFile(format!("{} is not a PEM certificate", cert_path.display()))
        })?;
        let (cert_name, cert_key) = check_certificate(&cert)
            .map_err(|e| Error::KeyFile(format!("{}: {e}", cert_path.display())))?;
        if cert_key != identity.public_key() {
            return Err(Error::KeyFile(format!(
                "{} does not match the private key",
                cert_path.display()
            )));
        }
        if cert_name != name {
            return Err(name_mismatch(&cert_name, name));
        }
        Ok(identity.with_certificate(cert))
    }
}

/// Закрытый ключ личности в виде ключа OpenSSL.
pub fn private_key(identity: &Identity) -> Result<PKey<Private>, Error> {
    Ok(PKey::private_key_from_raw_bytes(
        &identity.secret_key(),
        Id::ED25519,
    )?)
}

/// Ключ и сертификат для TLS: сохранённый сертификат или, если формат его
/// не хранит, самоподписанный, выпущенный сейчас.
pub fn credentials(identity: &Identity) -> Result<(PKey<Private>, X509), Error> {
    let key = private_key(identity)?;
    let cert = match identity.certificate() {
        Some(cert) => cert.clone(),
        None => self_signed_certificate(identity.name(), &key)?,
    };
    Ok((key, cert))
}

/// Самоподписанный сертификат пользователя: CN = имя, ключ Ed25519.
pub fn self_signed_certificate(name: &str, key: &PKeyRef<Private>) -> Result<X509, Error> {
    validate_name(name)?;
    let mut subject = X509NameBuilder::new()?;
    subject.append_entry_by_nid(Nid::COMMONNAME, name)?;
    let subject = subject.build();

    let mut serial = BigNum::new()?;
    serial.rand(127, MsbOption::MAYBE_ZERO, false)?;
    let mut b = X509::builder()?;
    b.set_version(2)?;
    let serial = serial.to_asn1_integer()?;
    let (not_before, not_after) = (
        Asn1Time::days_from_now(0)?,
        Asn1Time::days_from_now(CERT_DAYS)?,
    );
    b.set_serial_number(&serial)?;
    b.set_subject_name(&subject)?;
    b.set_issuer_name(&subject)?;
    b.set_pubkey(key)?;
    b.set_not_before(&not_before)?;
    b.set_not_after(&not_after)?;
    b.append_extension(BasicConstraints::new().critical().build()?)?;
    b.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
    b.append_extension(
        ExtendedKeyUsage::new()
            .server_auth()
            .client_auth()
            .build()?,
    )?;
    // Ed25519 хеширует сообщение сам: отдельный алгоритм хеша не задаётся.
    b.sign(key, MessageDigest::null())?;
    Ok(b.build())
}

/// Проверка сертификата пользователя из файла: Ed25519, подписан своим же
/// ключом, CN — допустимое имя. Возвращает имя и открытый ключ.
pub fn check_certificate(cert: &X509Ref) -> Result<(String, Vec<u8>), Error> {
    let (name, raw_key) = certificate_identity(cert)?;
    let key = cert.public_key()?;
    if !cert.verify(&key)? {
        return Err(Error::BadSignature);
    }
    Ok((name, raw_key))
}

/// Имя (CN) и открытый ключ Ed25519 сертификата, без проверки его подписи.
///
/// Годится для сертификата, полученного в рукопожатии TLS 1.3: сообщение
/// Certificate входит в хеш рукопожатия, который собеседник подписал ключом
/// этого сертификата (CertificateVerify), поэтому имя уже защищено от подмены.
/// Проверка самоподписи стоила бы ещё одной проверки Ed25519 на соединение.
pub fn certificate_identity(cert: &X509Ref) -> Result<(String, Vec<u8>), Error> {
    let key = cert.public_key()?;
    if key.id() != Id::ED25519 {
        return Err(Error::Crypto(format!(
            "certificate key is not {}",
            Ed25519::NAME
        )));
    }
    let mut names = cert.subject_name().entries_by_nid(Nid::COMMONNAME);
    let (Some(cn), None) = (names.next(), names.next()) else {
        return Err(Error::Malformed(
            "certificate must have exactly one common name".into(),
        ));
    };
    let name = cn.data().to_string()?;
    validate_name(&name)?;
    Ok((name, key.raw_public_key()?))
}

/// PKCS#8 `EncryptedPrivateKeyInfo` в PEM: PBES2 со scrypt и AES-256-CBC.
///
/// В `openssl` (Rust) шифрование PKCS#8 есть только с PBKDF2 по умолчанию
/// (2048 итераций), поэтому структура собирается функциями libcrypto.
fn encrypt_pkcs8(key: &PKeyRef<Private>, password: &str) -> Result<String, Error> {
    let salt = random_bytes::<SALT_LEN>()?;
    let pass_len = c_int::try_from(password.len())
        .map_err(|_| Error::KeyFile("password is too long".into()))?;
    let der = unsafe {
        let p8 = Owned(
            openssl_sys::EVP_PKEY2PKCS8(key.as_ptr()),
            openssl_sys::PKCS8_PRIV_KEY_INFO_free,
        );
        check(p8.0)?;
        let pbe = PKCS5_pbe2_set_scrypt(
            openssl_sys::EVP_aes_256_cbc(),
            salt.as_ptr(),
            SALT_LEN as c_int,
            ptr::null_mut(), // случайный IV
            1 << SCRYPT_LOG_N,
            SCRYPT_R,
            SCRYPT_P,
        );
        check(pbe)?;
        // При успехе `pbe` переходит во владение результата, при ошибке — нет.
        let sig = PKCS8_set0_pbe(password.as_ptr().cast(), pass_len, p8.0, pbe);
        if sig.is_null() {
            X509_ALGOR_free(pbe);
        }
        let sig = Owned(sig, X509_SIG_free);
        check(sig.0)?;
        let len = check_len(i2d_X509_SIG(sig.0, ptr::null_mut()))?;
        let mut der = vec![0u8; len];
        let mut out = der.as_mut_ptr();
        if check_len(i2d_X509_SIG(sig.0, &mut out))? != len {
            return Err(Error::Crypto("PKCS#8 encoding length changed".into()));
        }
        der
    };
    let base64 = openssl::base64::encode_block(&der);
    let mut pem = format!("{ENCRYPTED_HEADER}\n");
    for line in base64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str(ENCRYPTED_FOOTER);
    pem.push('\n');
    Ok(pem)
}

/// Указатель libcrypto, освобождаемый при выходе из области видимости.
struct Owned<T>(*mut T, unsafe extern "C" fn(*mut T));

impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { (self.1)(self.0) }
        }
    }
}

fn check<T>(p: *mut T) -> Result<(), Error> {
    if p.is_null() {
        Err(openssl::error::ErrorStack::get().into())
    } else {
        Ok(())
    }
}

fn check_len(len: c_int) -> Result<usize, Error> {
    usize::try_from(len)
        .ok()
        .filter(|&l| l > 0)
        .ok_or_else(|| openssl::error::ErrorStack::get().into())
}

/// `X509_SIG` (он же `EncryptedPrivateKeyInfo`); в `openssl-sys` его нет.
#[repr(C)]
struct X509Sig {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn PKCS5_pbe2_set_scrypt(
        cipher: *const openssl_sys::EVP_CIPHER,
        salt: *const c_uchar,
        saltlen: c_int,
        aiv: *mut c_uchar,
        n: u64,
        r: u64,
        p: u64,
    ) -> *mut openssl_sys::X509_ALGOR;
    fn PKCS8_set0_pbe(
        pass: *const c_char,
        passlen: c_int,
        p8inf: *mut openssl_sys::PKCS8_PRIV_KEY_INFO,
        pbe: *mut openssl_sys::X509_ALGOR,
    ) -> *mut X509Sig;
    fn i2d_X509_SIG(a: *const X509Sig, out: *mut *mut c_uchar) -> c_int;
    fn X509_SIG_free(a: *mut X509Sig);
    fn X509_ALGOR_free(a: *mut openssl_sys::X509_ALGOR);
}
