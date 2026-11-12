//! ClientHello / ServerHello: имя, открытый ключ подписи и доля обмена ключами.

use crate::Error;
use crate::codec::{ByteReader, ByteWriter};

pub const PROTOCOL_VERSION: u8 = 1;
pub const MAX_NAME_LEN: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub version: u8,
    pub suite: u8,
    pub name: String,
    pub identity_key: Vec<u8>,
    pub kex_share: Vec<u8>,
}

impl Hello {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = ByteWriter::new();
        w.u8(self.version)
            .u8(self.suite)
            .bytes16(self.name.as_bytes())
            .bytes16(&self.identity_key)
            .bytes16(&self.kex_share);
        w.into_inner()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = ByteReader::new(bytes);
        let version = r.u8()?;
        let suite = r.u8()?;
        let name = std::str::from_utf8(r.bytes16()?)
            .map_err(|_| Error::Malformed("user name is not valid UTF-8".into()))?
            .to_owned();
        let identity_key = r.bytes16()?.to_vec();
        let kex_share = r.bytes16()?.to_vec();
        r.finish()?;
        Ok(Self {
            version,
            suite,
            name,
            identity_key,
            kex_share,
        })
    }
}

/// Имя пользователя: 1–32 символа из `[A-Za-z0-9_.-]`.
pub fn validate_name(name: &str) -> Result<(), Error> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidName(name.to_owned()))
    }
}
