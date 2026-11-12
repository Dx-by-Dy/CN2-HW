//! Уровень записей: шифрование AES и имитовставка HMAC с номером записи.
//!
//! Данные кадра `Record`: `[тип: u8][номер: u64 BE][шифртекст][имитовставка]`.
//! Имитовставка = MAC(ключ, привязка ‖ тип ‖ номер ‖ шифртекст), где привязка —
//! хеш рукопожатия на этапе аутентификации и идентификатор сессии после него.
//! IV записи = базовый IV, у которого старшие 8 байт XOR номер записи.
//!
//! Горячий путь не выделяет память: кадр собирается в переиспользуемый буфер
//! отправителя, расшифровка выполняется на месте в буфере получателя,
//! ключи AES и HMAC подготовлены один раз на сессию.

use zeroize::Zeroizing;

use crate::Error;
use crate::crypto::{CipherSuite, KeyDerivation, MacAlgorithm, SymmetricCipher};
use crate::frame::{FRAME_HEADER_LEN, FrameKind, MAX_FRAME_PAYLOAD};

/// Заголовок записи: тип и номер.
pub const RECORD_HEADER_LEN: usize = 9;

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

type CipherKey<S> = <<S as CipherSuite>::Cipher as SymmetricCipher>::Key;
type CipherIv<S> = <<S as CipherSuite>::Cipher as SymmetricCipher>::Iv;
type MacKey<S> = <<S as CipherSuite>::Mac as MacAlgorithm>::Key;

/// Подготовленные ключ шифрования, базовый IV и ключ имитовставки одного направления.
pub struct DirectionKeys<S: CipherSuite> {
    enc_key: CipherKey<S>,
    iv: CipherIv<S>,
    mac_key: MacKey<S>,
}

impl<S: CipherSuite> DirectionKeys<S> {
    /// Выработка ключей из общего секрета; соль — хеш рукопожатия.
    pub fn derive(
        shared_secret: &[u8],
        transcript_hash: &[u8],
        direction: Direction,
    ) -> Result<Self, Error> {
        let k = <S::Cipher as SymmetricCipher>::KEY_LEN;
        let i = CipherIv::<S>::default().as_ref().len();
        let m = <S::Mac as MacAlgorithm>::KEY_LEN;
        if i < 8 {
            return Err(Error::Crypto("cipher IV must be at least 8 bytes".into()));
        }
        let mut okm = Zeroizing::new(vec![0u8; k + i + m]);
        S::Kdf::derive(transcript_hash, shared_secret, direction.label(), &mut okm)?;
        Ok(Self {
            enc_key: S::Cipher::new_key(&okm[..k])?,
            iv: S::Cipher::iv_from_slice(&okm[k..k + i])?,
            mac_key: S::Mac::new_key(&okm[k + i..]),
        })
    }
}

/// Защита записей одного направления со своим счётчиком.
pub struct RecordProtection<S: CipherSuite> {
    keys: DirectionKeys<S>,
    binding: Box<[u8]>,
    seq: u64,
}

impl<S: CipherSuite> RecordProtection<S> {
    pub fn new(keys: DirectionKeys<S>, binding: &[u8]) -> Self {
        Self {
            keys,
            binding: binding.into(),
            seq: 0,
        }
    }

    /// Смена привязки MAC (хеш рукопожатия → идентификатор сессии).
    pub fn set_binding(&mut self, binding: &[u8]) {
        self.binding = binding.into();
    }

    /// Номер следующей записи.
    pub fn next_seq(&self) -> u64 {
        self.seq
    }

    fn record_iv(&self, seq: u64) -> CipherIv<S> {
        let mut iv = self.keys.iv;
        for (b, s) in iv.as_mut().iter_mut().zip(seq.to_be_bytes()) {
            *b ^= s;
        }
        iv
    }

    /// Пропустить `n` номеров: записи с ними запечатаны или открыты через
    /// [`Self::seal_frame_at`] / [`Self::open_in_place_at`].
    pub fn skip(&mut self, n: u64) -> Result<(), Error> {
        self.seq = self
            .seq
            .checked_add(n)
            .ok_or_else(|| Error::Other("record sequence number overflow".into()))?;
        Ok(())
    }

    /// Длина кадра Record (с заголовком кадра) для сообщения длины `plaintext_len`.
    pub fn frame_len(plaintext_len: usize) -> usize {
        FRAME_HEADER_LEN + RECORD_HEADER_LEN + plaintext_len + <S::Mac as MacAlgorithm>::TAG_LEN
    }

    /// Запечатывает запись и дописывает в конец `out` готовый кадр Record
    /// вместе с заголовком кадра. Так несколько кадров собираются в один буфер
    /// и уходят в сокет одним системным вызовом.
    pub fn seal_frame(
        &mut self,
        content: ContentType,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let start = out.len();
        out.resize(start + Self::frame_len(plaintext.len()), 0);
        let sealed = self.seal_frame_at(self.seq, content, plaintext, &mut out[start..]);
        if let Err(e) = sealed {
            out.truncate(start);
            return Err(e);
        }
        self.skip(1)
    }

    /// Запечатывает запись с номером `seq` в `out` длиной ровно
    /// [`Self::frame_len`]. Счётчик не меняется: так записи одной пачки можно
    /// запечатывать параллельно, а потом сдвинуть счётчик через [`Self::skip`].
    pub fn seal_frame_at(
        &self,
        seq: u64,
        content: ContentType,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        let payload_len = RECORD_HEADER_LEN + plaintext.len() + <S::Mac as MacAlgorithm>::TAG_LEN;
        if payload_len > MAX_FRAME_PAYLOAD {
            return Err(Error::Other(format!(
                "message of {} bytes is too long",
                plaintext.len()
            )));
        }
        if out.len() != FRAME_HEADER_LEN + payload_len {
            return Err(Error::Other(
                "output does not match the frame length".into(),
            ));
        }
        let body = FRAME_HEADER_LEN + RECORD_HEADER_LEN;
        let tag_at = body + plaintext.len();
        out[0] = FrameKind::Record as u8;
        out[1..FRAME_HEADER_LEN].copy_from_slice(&(payload_len as u32).to_be_bytes());
        out[FRAME_HEADER_LEN] = content as u8;
        out[FRAME_HEADER_LEN + 1..body].copy_from_slice(&seq.to_be_bytes());
        out[body..tag_at].copy_from_slice(plaintext);
        S::Cipher::encrypt_in_place(
            &self.keys.enc_key,
            &self.record_iv(seq),
            &mut out[body..tag_at],
        )?;
        // Заголовок записи и шифртекст лежат подряд — MAC считается без копирования.
        let tag = S::Mac::compute(
            &self.keys.mac_key,
            &[&self.binding, &out[FRAME_HEADER_LEN..tag_at]],
        );
        out[tag_at..].copy_from_slice(tag.as_ref());
        Ok(())
    }

    /// То же, что [`Self::seal_frame`], но в новый буфер (для рукопожатия).
    pub fn seal(&mut self, content: ContentType, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        self.seal_frame(content, plaintext, &mut out)?;
        Ok(out)
    }

    /// Проверка и расшифровка данных кадра Record на месте.
    /// Возвращает тип записи и открытый текст внутри `payload`.
    pub fn open_in_place<'a>(
        &mut self,
        payload: &'a mut [u8],
    ) -> Result<(ContentType, &'a [u8]), Error> {
        let opened = Self::open_in_place_at(self, self.seq, payload)?;
        self.skip(1)?;
        Ok(opened)
    }

    /// То же, что [`Self::open_in_place`], но запись должна иметь номер `seq`,
    /// а счётчик не меняется (для параллельного открытия пачки). Открытый текст
    /// всегда лежит в `payload[RECORD_HEADER_LEN..]`, сразу за заголовком записи.
    pub fn open_in_place_at<'a>(
        &self,
        seq: u64,
        payload: &'a mut [u8],
    ) -> Result<(ContentType, &'a [u8]), Error> {
        let tag_len = <S::Mac as MacAlgorithm>::TAG_LEN;
        if payload.len() < RECORD_HEADER_LEN + tag_len {
            return Err(Error::Malformed("record is too short".into()));
        }
        let split = payload.len() - tag_len;
        let (body, tag) = payload.split_at_mut(split);

        // Сначала целостность, потом всё остальное.
        S::Mac::verify(&self.keys.mac_key, &[&self.binding, body], tag)?;

        let (header, ciphertext) = body.split_at_mut(RECORD_HEADER_LEN);
        let got = u64::from_be_bytes(header[1..].try_into().unwrap());
        if got != seq {
            return Err(Error::BadSequence { expected: seq, got });
        }
        let content = ContentType::from_u8(header[0])
            .ok_or_else(|| Error::Malformed(format!("unknown record type {}", header[0])))?;
        S::Cipher::decrypt_in_place(&self.keys.enc_key, &self.record_iv(seq), ciphertext)?;
        Ok((content, ciphertext))
    }
}

/// Запечатывание записей без знания набора алгоритмов (для задачи записи).
/// `Sync`: записи одной пачки запечатываются параллельно через `seal_frame_at`.
pub trait RecordSealer: Send + Sync {
    fn seal_frame(
        &mut self,
        content: ContentType,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Error>;
    fn seal_frame_at(
        &self,
        seq: u64,
        content: ContentType,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error>;
    fn frame_len(&self, plaintext_len: usize) -> usize;
    fn next_seq(&self) -> u64;
    fn skip(&mut self, n: u64) -> Result<(), Error>;
}

/// Проверка и расшифровка записей без знания набора алгоритмов.
/// `Sync`: записи одной пачки открываются параллельно через `open_in_place_at`.
pub trait RecordOpener: Send + Sync {
    fn open_in_place<'a>(
        &mut self,
        payload: &'a mut [u8],
    ) -> Result<(ContentType, &'a [u8]), Error>;
    fn open_in_place_at<'a>(
        &self,
        seq: u64,
        payload: &'a mut [u8],
    ) -> Result<(ContentType, &'a [u8]), Error>;
    fn next_seq(&self) -> u64;
    fn skip(&mut self, n: u64) -> Result<(), Error>;
}

impl<S: CipherSuite> RecordSealer for RecordProtection<S> {
    fn seal_frame(
        &mut self,
        content: ContentType,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        RecordProtection::seal_frame(self, content, plaintext, out)
    }

    fn seal_frame_at(
        &self,
        seq: u64,
        content: ContentType,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        RecordProtection::seal_frame_at(self, seq, content, plaintext, out)
    }

    fn frame_len(&self, plaintext_len: usize) -> usize {
        Self::frame_len(plaintext_len)
    }

    fn next_seq(&self) -> u64 {
        self.seq
    }

    fn skip(&mut self, n: u64) -> Result<(), Error> {
        RecordProtection::skip(self, n)
    }
}

impl<S: CipherSuite> RecordOpener for RecordProtection<S> {
    fn open_in_place<'a>(
        &mut self,
        payload: &'a mut [u8],
    ) -> Result<(ContentType, &'a [u8]), Error> {
        RecordProtection::open_in_place(self, payload)
    }

    fn open_in_place_at<'a>(
        &self,
        seq: u64,
        payload: &'a mut [u8],
    ) -> Result<(ContentType, &'a [u8]), Error> {
        RecordProtection::open_in_place_at(self, seq, payload)
    }

    fn next_seq(&self) -> u64 {
        self.seq
    }

    fn skip(&mut self, n: u64) -> Result<(), Error> {
        RecordProtection::skip(self, n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::X25519Suite;

    type Rp = RecordProtection<X25519Suite>;

    fn pair(binding: &[u8]) -> (Rp, Rp) {
        let keys =
            || DirectionKeys::derive(b"secret", b"transcript", Direction::ClientToServer).unwrap();
        (Rp::new(keys(), binding), Rp::new(keys(), binding))
    }

    /// Данные кадра без заголовка кадра.
    fn seal(rp: &mut Rp, text: &[u8]) -> Vec<u8> {
        let frame = rp.seal(ContentType::Data, text).unwrap();
        assert_eq!(frame[0], FrameKind::Record as u8);
        let len = u32::from_be_bytes(frame[1..5].try_into().unwrap()) as usize;
        assert_eq!(len, frame.len() - FRAME_HEADER_LEN);
        frame[FRAME_HEADER_LEN..].to_vec()
    }

    #[test]
    fn roundtrip_and_ciphertext_differs_per_record() {
        let (mut tx, mut rx) = pair(b"session");
        let mut a = seal(&mut tx, b"same text");
        let mut b = seal(&mut tx, b"same text");
        assert_ne!(
            a[9..18],
            b[9..18],
            "IV must change with the sequence number"
        );
        assert_eq!(
            rx.open_in_place(&mut a).unwrap(),
            (ContentType::Data, &b"same text"[..])
        );
        assert_eq!(
            rx.open_in_place(&mut b).unwrap(),
            (ContentType::Data, &b"same text"[..])
        );
    }

    #[test]
    fn reused_buffer_produces_identical_frames() {
        let (mut a, _) = pair(b"session");
        let (mut b, _) = pair(b"session");
        let mut buf = vec![0xffu8; 4096];
        let mut expected = Vec::new();
        for text in [&b"long message ............"[..], b"short", b""] {
            buf.clear();
            a.seal_frame(ContentType::Data, text, &mut buf).unwrap();
            let frame = b.seal(ContentType::Data, text).unwrap();
            assert_eq!(buf, frame);
            expected.extend_from_slice(&frame);
        }
        // Пакет из нескольких кадров в одном буфере.
        let (mut c, mut rx) = pair(b"session");
        buf.clear();
        for text in [&b"long message ............"[..], b"short", b""] {
            c.seal_frame(ContentType::Data, text, &mut buf).unwrap();
        }
        assert_eq!(buf, expected);
        let mut rest = &mut buf[..];
        for text in [&b"long message ............"[..], b"short", b""] {
            let len = u32::from_be_bytes(rest[1..5].try_into().unwrap()) as usize;
            let (frame, tail) = rest.split_at_mut(FRAME_HEADER_LEN + len);
            let (_, data) = rx.open_in_place(&mut frame[FRAME_HEADER_LEN..]).unwrap();
            assert_eq!(data, text);
            rest = tail;
        }
    }

    #[test]
    fn replay_reorder_and_tampering_are_rejected() {
        let (mut tx, mut rx) = pair(b"session");
        let first = seal(&mut tx, b"one");
        let second = seal(&mut tx, b"two");
        assert!(matches!(
            rx.open_in_place(&mut second.clone()),
            Err(Error::BadSequence {
                expected: 0,
                got: 1
            })
        ));
        rx.open_in_place(&mut first.clone()).unwrap();
        assert!(matches!(
            rx.open_in_place(&mut first.clone()),
            Err(Error::BadSequence { .. })
        ));

        for i in 0..second.len() {
            let mut bad = second.clone();
            bad[i] ^= 0x80;
            assert!(
                matches!(rx.open_in_place(&mut bad), Err(Error::BadMac)),
                "byte {i}"
            );
        }
        rx.open_in_place(&mut second.clone()).unwrap();
    }

    #[test]
    fn record_from_another_session_is_rejected() {
        let (mut tx, _) = pair(b"session A");
        let (_, mut rx) = pair(b"session B");
        let mut payload = seal(&mut tx, b"hello");
        assert!(matches!(rx.open_in_place(&mut payload), Err(Error::BadMac)));
    }
}
