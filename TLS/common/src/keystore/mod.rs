//! Хранение ключей пользователя на диске.
//!
//! Формат файлов скрыт за трейтом [`KeyStore`]; приложения работают с ним через
//! [`KeyFormat`] и [`load`], который узнаёт формат по содержимому файла.
//!
//! | Формат | Закрытый ключ | Открытая часть |
//! |--------|---------------|----------------|
//! | `securechat` | свой текстовый файл: Argon2id → HKDF → AES-256-CTR + HMAC-SHA-512 | `<ключ>.pub`: имя и ключ |
//! | `pem` | стандартный PKCS#8 PEM под паролем: PBES2 (scrypt, AES-256-CBC) | `<ключ>.crt`: самоподписанный X.509, имя в CN |
//!
//! Файлы формата `pem` читает и создаёт `openssl` (`pkey`, `x509`, `req`).

mod native;
pub mod pem;

use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::{Error, Identity};

pub use native::NativeStore;
pub use pem::PemStore;

/// Формат файлов ключей пользователя.
pub trait KeyStore: Sync {
    fn format(&self) -> KeyFormat;

    /// Файл открытой части для файла закрытого ключа.
    fn public_path(&self, private_path: &Path) -> PathBuf;

    /// Сохранить закрытый ключ (под паролем) и открытую часть.
    /// Существующие файлы не перезаписываются.
    fn save(&self, identity: &Identity, private_path: &Path, password: &str) -> Result<(), Error>;

    /// Загрузить и расшифровать ключ. Проверяет, что файл принадлежит
    /// пользователю `name` и что открытая часть соответствует закрытому ключу.
    fn load(&self, name: &str, private_path: &Path, password: &str) -> Result<Identity, Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFormat {
    /// Собственный формат SecureChat.
    SecureChat,
    /// PKCS#8 PEM и сертификат X.509 (OpenSSL).
    Pem,
}

impl KeyFormat {
    pub const ALL: [KeyFormat; 2] = [Self::SecureChat, Self::Pem];

    pub fn cli_name(self) -> &'static str {
        match self {
            Self::SecureChat => "securechat",
            Self::Pem => "pem",
        }
    }

    pub fn store(self) -> &'static dyn KeyStore {
        match self {
            Self::SecureChat => &NativeStore,
            Self::Pem => &PemStore,
        }
    }

    /// Формат файла закрытого ключа по его первой строке.
    pub fn detect(private_path: &Path) -> Result<Self, Error> {
        let mut head = [0u8; 64];
        let n = fs::File::open(private_path)
            .and_then(|mut f| f.read(&mut head))
            .map_err(|e| Error::KeyFile(format!("cannot read {}: {e}", private_path.display())))?;
        let first_line = head[..n].split(|&b| b == b'\n').next().unwrap_or_default();
        let first_line = String::from_utf8_lossy(first_line);
        match first_line.trim_end() {
            native::PRIVATE_HEADER => Ok(Self::SecureChat),
            pem::ENCRYPTED_HEADER => Ok(Self::Pem),
            pem::PLAIN_HEADER => Err(Error::KeyFile(format!(
                "{} is not encrypted: private keys must be protected by a password",
                private_path.display()
            ))),
            _ => Err(Error::KeyFile(format!(
                "{} is not a private key file in a supported format ({})",
                private_path.display(),
                Self::ALL.map(Self::cli_name).join(", ")
            ))),
        }
    }
}

impl fmt::Display for KeyFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.cli_name())
    }
}

impl FromStr for KeyFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|f| f.cli_name().eq_ignore_ascii_case(s))
            .ok_or_else(|| {
                format!(
                    "unknown key format '{s}', expected one of: {}",
                    Self::ALL.map(Self::cli_name).join(", ")
                )
            })
    }
}

/// Загрузка ключа в любом поддерживаемом формате (формат — по содержимому файла).
pub fn load(name: &str, private_path: &Path, password: &str) -> Result<Identity, Error> {
    KeyFormat::detect(private_path)?
        .store()
        .load(name, private_path, password)
}

/// Путь `<файл><суффикс>` рядом с файлом закрытого ключа.
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// Ни один из файлов не должен существовать: ключи не перезаписываются.
fn ensure_absent(paths: &[&Path]) -> Result<(), Error> {
    match paths.iter().find(|p| p.exists()) {
        Some(p) => Err(Error::KeyFile(format!("{} already exists", p.display()))),
        None => Ok(()),
    }
}

/// Создание файла без перезаписи существующего; закрытый ключ — с правами 0600.
fn write_new(path: &Path, content: &[u8], private: bool) -> Result<(), Error> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options
        .open(path)
        .map_err(|e| Error::KeyFile(format!("cannot create {}: {e}", path.display())))?;
    file.write_all(content)?;
    Ok(())
}

fn read_file(path: &Path) -> Result<Vec<u8>, Error> {
    fs::read(path).map_err(|e| Error::KeyFile(format!("cannot read {}: {e}", path.display())))
}

fn name_mismatch(file_name: &str, name: &str) -> Error {
    Error::KeyFile(format!(
        "key file belongs to user '{file_name}', not '{name}'"
    ))
}
