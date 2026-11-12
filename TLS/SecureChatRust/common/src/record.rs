//! Уровень записей: шифрование AES и имитовставка HMAC с номером записи.
//!
//! Данные кадра `Record`: `[тип: u8][номер: u64 BE][шифртекст][имитовставка]`.
//! Имитовставка = MAC(ключ, привязка ‖ тип ‖ номер ‖ шифртекст), где привязка —
//! хеш рукопожатия на этапе аутентификации и идентификатор сессии после него.
//! IV записи = базовый IV, у которого старшие 8 байт XOR номер записи.

use std::marker::PhantomData;

use zeroize::Zeroizing;

use crate::Error;
use crate::codec::{ByteReader, ByteWriter};
use crate::crypto::{CipherSuite, KeyDerivation, MacAlgorithm, SymmetricCipher};
use crate::frame::{Frame, FrameKind};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ContentType {
    /// Подтверждение личности (случайное сообщение + подпись).
    Auth = 1,
    /// Сообщение пользователя.
    Data = 2,
    /// Штатное завершение сессии.
    Close = 3,
}

impl ContentType {
    pub fn from_u8(v: u8) -> Option<Self> {
        [Self::Auth, Self::Data, Self::Close]
            .into_iter()
            .find(|t| *t as u8 == v)
    }
}

/// Направление передачи; у каждого свои ключи.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

impl Direction {
    fn label(self) -> &'static [u8] {
        match self {
            Self::ClientToServer => b"securechat v1 keys client->server",
            Self::ServerToClient => b"securechat v1 keys server->client",
        }
    }
}

/// Ключ шифрования, базовый IV и ключ имитовставки одного направления.
pub struct DirectionKeys {
    pub enc_key: Zeroizing<Vec<u8>>,
    pub iv: Vec<u8>,
    pub mac_key: Zeroizing<Vec<u8>>,
}

impl DirectionKeys {
    /// Выработка ключей из общего секрета; соль — хеш рукопожатия.
    pub fn derive<S: CipherSuite>(
        shared_secret: &[u8],
        transcript_hash: &[u8],
        direction: Direction,
    ) -> Result<Self, Error> {
        let (k, i, m) = (
            <S::Cipher as SymmetricCipher>::KEY_LEN,
            <S::Cipher as SymmetricCipher>::IV_LEN,
            <S::Mac as MacAlgorithm>::KEY_LEN,
        );
        let mut okm = Zeroizing::new(vec![0u8; k + i + m]);
        S::Kdf::derive(transcript_hash, shared_secret, direction.label(), &mut okm)?;
        Ok(Self {
            enc_key: Zeroizing::new(okm[..k].to_vec()),
            iv: okm[k..k + i].to_vec(),
            mac_key: Zeroizing::new(okm[k + i..].to_vec()),
        })
    }
}

/// Защита записей одного направления со своим счётчиком.
pub struct RecordProtection<S: CipherSuite> {
    keys: DirectionKeys,
    binding: Vec<u8>,
    seq: u64,
    _suite: PhantomData<S>,
}

impl<S: CipherSuite> RecordProtection<S> {
    pub fn new(keys: DirectionKeys, binding: Vec<u8>) -> Self {
        assert!(keys.iv.len() >= 8, "cipher IV must be at least 8 bytes");
        Self {
            keys,
            binding,
            seq: 0,
            _suite: PhantomData,
        }
    }

    /// Смена привязки MAC (хеш рукопожатия → идентификатор сессии).
    pub fn set_binding(&mut self, binding: Vec<u8>) {
        self.binding = binding;
    }

    /// Номер следующей записи.
    pub fn next_seq(&self) -> u64 {
        self.seq
    }

    fn record_iv(&self, seq: u64) -> Vec<u8> {
        let mut iv = self.keys.iv.clone();
        for (b, s) in iv.iter_mut().zip(seq.to_be_bytes()) {
            *b ^= s;
        }
        iv
    }

    fn mac_parts<'a>(&'a self, header: &'a [u8], ciphertext: &'a [u8]) -> [&'a [u8]; 3] {
        [&self.binding, header, ciphertext]
    }

    pub fn seal(&mut self, content: ContentType, plaintext: &[u8]) -> Result<Frame, Error> {
        let seq = self.seq;
        let ciphertext = S::Cipher::encrypt(&self.keys.enc_key, &self.record_iv(seq), plaintext)?;
        let mut header = ByteWriter::new();
        header.u8(content as u8).u64(seq);
        let header = header.into_inner();
        let tag = S::Mac::compute(&self.keys.mac_key, &self.mac_parts(&header, &ciphertext));
        self.seq = seq
            .checked_add(1)
            .ok_or_else(|| Error::Other("record sequence number overflow".into()))?;

        let mut payload = header;
        payload.extend_from_slice(&ciphertext);
        payload.extend_from_slice(&tag);
        Ok(Frame::new(FrameKind::Record, payload))
    }

    pub fn open(&mut self, frame: &Frame) -> Result<(ContentType, Vec<u8>), Error> {
        if frame.kind != FrameKind::Record {
            return Err(Error::Unexpected(format!(
                "expected Record, got {}",
                frame.kind.name()
            )));
        }
        let tag_len = <S::Mac as MacAlgorithm>::TAG_LEN;
        if frame.payload.len() < 9 + tag_len {
            return Err(Error::Malformed("record is too short".into()));
        }
        let (body, tag) = frame.payload.split_at(frame.payload.len() - tag_len);
        let (header, ciphertext) = body.split_at(9);

        // Сначала целостность, потом всё остальное.
        S::Mac::verify(&self.keys.mac_key, &self.mac_parts(header, ciphertext), tag)?;

        let mut r = ByteReader::new(header);
        let content = r.u8()?;
        let seq = r.u64()?;
        if seq != self.seq {
            return Err(Error::BadSequence {
                expected: self.seq,
                got: seq,
            });
        }
        let content = ContentType::from_u8(content)
            .ok_or_else(|| Error::Malformed(format!("unknown record type {content}")))?;
        let plaintext = S::Cipher::decrypt(&self.keys.enc_key, &self.record_iv(seq), ciphertext)?;
        self.seq = seq
            .checked_add(1)
            .ok_or_else(|| Error::Other("record sequence number overflow".into()))?;
        Ok((content, plaintext))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::X25519Suite;

    fn pair(binding: &[u8]) -> (RecordProtection<X25519Suite>, RecordProtection<X25519Suite>) {
        let keys = || {
            DirectionKeys::derive::<X25519Suite>(
                b"secret",
                b"transcript",
                Direction::ClientToServer,
            )
            .unwrap()
        };
        (
            RecordProtection::new(keys(), binding.to_vec()),
            RecordProtection::new(keys(), binding.to_vec()),
        )
    }

    #[test]
    fn roundtrip_and_ciphertext_differs_per_record() {
        let (mut tx, mut rx) = pair(b"session");
        let a = tx.seal(ContentType::Data, b"same text").unwrap();
        let b = tx.seal(ContentType::Data, b"same text").unwrap();
        assert_ne!(
            a.payload[9..18],
            b.payload[9..18],
            "IV must change with the sequence number"
        );
        assert_eq!(
            rx.open(&a).unwrap(),
            (ContentType::Data, b"same text".to_vec())
        );
        assert_eq!(
            rx.open(&b).unwrap(),
            (ContentType::Data, b"same text".to_vec())
        );
    }

    #[test]
    fn replay_reorder_and_tampering_are_rejected() {
        let (mut tx, mut rx) = pair(b"session");
        let first = tx.seal(ContentType::Data, b"one").unwrap();
        let second = tx.seal(ContentType::Data, b"two").unwrap();
        assert!(matches!(
            rx.open(&second),
            Err(Error::BadSequence {
                expected: 0,
                got: 1
            })
        ));
        rx.open(&first).unwrap();
        assert!(matches!(rx.open(&first), Err(Error::BadSequence { .. })));

        for i in 0..second.payload.len() {
            let mut bad = second.clone();
            bad.payload[i] ^= 0x80;
            assert!(matches!(rx.open(&bad), Err(Error::BadMac)), "byte {i}");
        }
        rx.open(&second).unwrap();
    }

    #[test]
    fn record_from_another_session_is_rejected() {
        let (mut tx, _) = pair(b"session A");
        let (_, mut rx) = pair(b"session B");
        let frame = tx.seal(ContentType::Data, b"hello").unwrap();
        assert!(matches!(rx.open(&frame), Err(Error::BadMac)));
    }
}
