//! Кадр протокола поверх TCP: `[тип: u8][длина: u32 BE][данные]`.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::Error;

pub const FRAME_HEADER_LEN: usize = 5;
/// Ограничение на размер данных кадра (защита от исчерпания памяти).
pub const MAX_FRAME_PAYLOAD: usize = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    ClientHello = 0x01,
    ServerHello = 0x02,
    /// Зашифрованная запись (аутентификация, сообщение, закрытие).
    Record = 0x10,
    /// Открытое уведомление об ошибке перед разрывом.
    Alert = 0x7f,
}

impl FrameKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        [
            Self::ClientHello,
            Self::ServerHello,
            Self::Record,
            Self::Alert,
        ]
        .into_iter()
        .find(|k| *k as u8 == v)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::ClientHello => "ClientHello",
            Self::ServerHello => "ServerHello",
            Self::Record => "Record",
            Self::Alert => "Alert",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub kind: FrameKind,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn new(kind: FrameKind, payload: Vec<u8>) -> Self {
        Self { kind, payload }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FRAME_HEADER_LEN + self.payload.len());
        self.encode_into(&mut out);
        out
    }

    /// Дописать закодированный кадр в конец `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.kind as u8);
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.payload);
    }

    /// Разбор кадра целиком из буфера.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < FRAME_HEADER_LEN {
            return Err(Error::Malformed("frame header is truncated".into()));
        }
        let (kind, len) = parse_header(bytes[..FRAME_HEADER_LEN].try_into().unwrap())?;
        if bytes.len() != FRAME_HEADER_LEN + len {
            return Err(Error::Malformed(
                "frame length does not match header".into(),
            ));
        }
        Ok(Self::new(kind, bytes[FRAME_HEADER_LEN..].to_vec()))
    }

    /// Чтение кадра из потока. Закрытие потока до заголовка — `ConnectionClosed`.
    pub async fn read_from(r: &mut (impl AsyncRead + Unpin)) -> Result<Self, Error> {
        let mut payload = Vec::new();
        let (kind, len) = read_frame_into(r, &mut payload).await?;
        payload.truncate(len);
        Ok(Self::new(kind, payload))
    }

    /// Запись одним вызовом, чтобы кадр по возможности ушёл одним сегментом.
    pub async fn write_to(&self, w: &mut (impl AsyncWrite + Unpin)) -> Result<(), Error> {
        w.write_all(&self.encode()).await?;
        w.flush().await?;
        Ok(())
    }
}

pub(crate) fn parse_header(header: &[u8; FRAME_HEADER_LEN]) -> Result<(FrameKind, usize), Error> {
    let kind = FrameKind::from_u8(header[0])
        .ok_or_else(|| Error::Malformed(format!("unknown frame type 0x{:02x}", header[0])))?;
    let len = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
    if len > MAX_FRAME_PAYLOAD {
        return Err(Error::Malformed(format!(
            "frame of {len} bytes exceeds the limit"
        )));
    }
    Ok((kind, len))
}

async fn read_header(r: &mut (impl AsyncRead + Unpin)) -> Result<[u8; FRAME_HEADER_LEN], Error> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    match r.read_exact(&mut header[..1]).await {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(Error::ConnectionClosed),
        other => {
            other?;
        }
    }
    read_exact_or_closed(r, &mut header[1..]).await?;
    Ok(header)
}

/// Чтение кадра в переиспользуемый буфер: данные кадра окажутся в `buf[..len]`.
///
/// Буфер только растёт и не обнуляется заново, поэтому в установившемся
/// режиме чтение не выделяет память.
pub async fn read_frame_into(
    r: &mut (impl AsyncRead + Unpin),
    buf: &mut Vec<u8>,
) -> Result<(FrameKind, usize), Error> {
    let (kind, len) = parse_header(&read_header(r).await?)?;
    if buf.len() < len {
        buf.resize(len, 0);
    }
    read_exact_or_closed(r, &mut buf[..len]).await?;
    Ok((kind, len))
}

/// Чтение кадра как сырых байт (заголовок + данные) с проверкой заголовка.
pub async fn read_raw_frame(r: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>, Error> {
    let header = read_header(r).await?;
    let (_, len) = parse_header(&header)?;
    let mut out = vec![0u8; FRAME_HEADER_LEN + len];
    out[..FRAME_HEADER_LEN].copy_from_slice(&header);
    read_exact_or_closed(r, &mut out[FRAME_HEADER_LEN..]).await?;
    Ok(out)
}

async fn read_exact_or_closed(
    r: &mut (impl AsyncRead + Unpin),
    buf: &mut [u8],
) -> Result<(), Error> {
    r.read_exact(buf).await.map(|_| ()).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            Error::Malformed("connection closed in the middle of a frame".into())
        } else {
            Error::Io(e)
        }
    })
}
