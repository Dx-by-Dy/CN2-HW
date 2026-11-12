//! Криптография: абстрактные трейты и их реализации.

mod aes_ctr;
mod ed25519;
mod hybrid;
mod ml_kem;
mod random;
mod sha512;
mod suites;
mod traits;
mod x25519;

pub use aes_ctr::Aes256Ctr;
pub use ed25519::Ed25519;
pub use hybrid::Hybrid;
pub use ml_kem::MlKem768;
pub use random::{fill_random, random_bytes};
pub use sha512::{HkdfSha512, HmacSha512, Sha512};
pub use suites::{HybridSuite, MlKem768Suite, SuiteId, X25519Suite};
pub use traits::{
    CipherSuite, HashFunction, KeyDerivation, KeyExchange, MacAlgorithm, SharedSecret,
    SignatureScheme, SymmetricCipher,
};
pub use x25519::X25519;
