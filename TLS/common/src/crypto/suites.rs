use std::fmt;
use std::str::FromStr;

use super::{
    Aes256Ctr, CipherSuite, Ed25519, HkdfSha512, HmacSha512, Hybrid, MlKem768, Sha512, X25519,
};

/// Идентификатор набора алгоритмов, передаётся в ClientHello.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SuiteId {
    X25519 = 1,
    MlKem768 = 2,
    HybridX25519MlKem768 = 3,
}

impl SuiteId {
    pub const ALL: [SuiteId; 3] = [Self::X25519, Self::MlKem768, Self::HybridX25519MlKem768];

    pub fn from_u8(v: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|s| *s as u8 == v)
    }

    /// Короткое имя для командной строки.
    pub fn cli_name(self) -> &'static str {
        match self {
            Self::X25519 => "x25519",
            Self::MlKem768 => "mlkem768",
            Self::HybridX25519MlKem768 => "hybrid",
        }
    }

    /// Полное описание набора.
    pub fn description(self) -> &'static str {
        match self {
            Self::X25519 => "X25519 / Ed25519 / AES-256-CTR / HMAC-SHA-512 / HKDF-SHA-512",
            Self::MlKem768 => "ML-KEM-768 / Ed25519 / AES-256-CTR / HMAC-SHA-512 / HKDF-SHA-512",
            Self::HybridX25519MlKem768 => {
                "X25519+ML-KEM-768 / Ed25519 / AES-256-CTR / HMAC-SHA-512 / HKDF-SHA-512"
            }
        }
    }
}

impl fmt::Display for SuiteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.description())
    }
}

impl FromStr for SuiteId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|id| id.cli_name().eq_ignore_ascii_case(s))
            .ok_or_else(|| {
                let names: Vec<_> = Self::ALL.iter().map(|id| id.cli_name()).collect();
                format!(
                    "unknown key exchange '{s}', expected one of: {}",
                    names.join(", ")
                )
            })
    }
}

/// Классический ECDH.
pub struct X25519Suite;
/// Постквантовый KEM.
pub struct MlKem768Suite;
/// Гибрид классического и постквантового обмена.
pub struct HybridSuite;

impl CipherSuite for X25519Suite {
    const ID: SuiteId = SuiteId::X25519;
    type Kex = X25519;
    type Sig = Ed25519;
    type Cipher = Aes256Ctr;
    type Mac = HmacSha512;
    type Hash = Sha512;
    type Kdf = HkdfSha512;
}

impl CipherSuite for MlKem768Suite {
    const ID: SuiteId = SuiteId::MlKem768;
    type Kex = MlKem768;
    type Sig = Ed25519;
    type Cipher = Aes256Ctr;
    type Mac = HmacSha512;
    type Hash = Sha512;
    type Kdf = HkdfSha512;
}

impl CipherSuite for HybridSuite {
    const ID: SuiteId = SuiteId::HybridX25519MlKem768;
    type Kex = Hybrid<X25519, MlKem768>;
    type Sig = Ed25519;
    type Cipher = Aes256Ctr;
    type Mac = HmacSha512;
    type Hash = Sha512;
    type Kdf = HkdfSha512;
}
