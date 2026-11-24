//! Установленная сессия: отправка и приём сообщений по защищённому каналу.
//!
//! Отправка — в [`crate::SessionSender`] (быстрый путь и очередь с пакетной записью).
//! Приём идёт напрямую: сокет читается в буфер получателя, все целые кадры
//! из прочитанного проверяются и расшифровываются на месте, большая пачка — в
//! несколько потоков (см. [`crate::Tuning::crypto_threads`]).

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::ops::Range;

use tokio::io::{AsyncReadExt, BufReader};
use tokio::net::tcp::OwnedReadHalf;

use crate::Error;
use crate::crypto::SuiteId;
use crate::frame::{FRAME_HEADER_LEN, Frame, FrameKind, parse_header};
use crate::parallel;
use crate::record::{ContentType, RECORD_HEADER_LEN, RecordOpener};
use crate::sender::SessionSender;
use crate::tuning::Tuning;

/// Длина случайного сообщения каждой стороны.
pub const RANDOM_LEN: usize = 32;
/// Идентификатор сессии: случайные сообщения клиента и сервера.
pub const SESSION_ID_LEN: usize = 2 * RANDOM_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

/// Параметры установленной сессии.
#[derive(Clone, Debug)]
pub struct SessionInfo {
    pub role: Role,
    pub peer_name: String,
    pub peer_public_key: Box<[u8]>,
    pub peer_addr: SocketAddr,
    /// Обмен ключами (в TLS — по договорённой группе).
    pub suite: SuiteId,
    /// Протокол и алгоритмы для журнала.
    pub protocol: String,
    /// Случайное сообщение клиента ‖ случайное сообщение сервера.
    pub session_id: [u8; SESSION_ID_LEN],
}

impl SessionInfo {
    /// Короткая запись идентификатора сессии для журнала.
    pub fn short_id(&self) -> String {
        hex::encode(&self.session_id[..8])
    }

    /// Описание сессии для журнала.
    pub fn summary(&self) -> String {
        format!(
            "peer '{}' at {}, session id {}..., {}",
            self.peer_name,
            self.peer_addr,
            self.short_id(),
            self.protocol
        )
    }
}

/// Сессия: параметры, отправитель (можно клонировать) и получатель.
pub struct SecureSession {
    pub info: SessionInfo,
    pub sender: SessionSender,
    pub receiver: SessionReceiver,
}

/// Что пришло от собеседника. Сообщение лежит во внутреннем буфере
/// получателя и действительно до следующего вызова `receive`.
#[derive(Debug, PartialEq, Eq)]
pub enum Incoming<'a> {
    Message(&'a [u8]),
    /// Собеседник штатно завершил сессию.
    Closed,
}

/// Начальный размер буфера чтения сессии (дальше растёт до предела).
pub(crate) const INITIAL_READ_BYTES: usize = 16 * 1024;

/// Открытая запись, ещё не отданная `receive`.
enum Opened {
    /// Сообщение: где лежит открытый текст в буфере получателя.
    Message(Range<usize>),
    Closed,
}

/// Принимающая половина: чтение и расшифровка на месте, без копирования.
///
/// Сокет читается в `buf`; непрочитанные байты лежат в `buf[pos..end]`. Все
/// целые кадры Record из прочитанного открываются сразу, по порядку номеров, и
/// отдаются по одному. Ошибка отдаётся после сообщений, открытых до неё.
pub struct SessionReceiver {
    reader: OwnedReadHalf,
    opener: Box<dyn RecordOpener>,
    buf: Vec<u8>,
    pos: usize,
    end: usize,
    /// Открытые записи пачки, по порядку.
    ready: VecDeque<Opened>,
    /// Ошибка, которую отдать, когда `ready` опустеет.
    pending: Option<Error>,
    /// Сколько читать за один вызов сейчас, байт: начинается с
    /// [`INITIAL_READ_BYTES`] и удваивается, пока чтение заполняет буфер целиком,
    /// до `read_limit`. Короткой сессии (рукопожатие и пара записей) большой
    /// буфер не нужен, а его выделение и обнуление стоили бы ей заметно.
    read_chunk: usize,
    /// Предел буфера чтения ([`Tuning::read_buffer_bytes`]).
    read_limit: usize,
    /// Потоков на открытие одной пачки.
    crypto_threads: usize,
    /// Пул для кусков пачки (нет при одном потоке).
    pool: Option<&'static parallel::CryptoPool>,
    /// Смещения и длины данных кадров текущей пачки (переиспользуются).
    offsets: Vec<usize>,
    lens: Vec<usize>,
}

impl SessionReceiver {
    /// Получатель после рукопожатия: байты, уже прочитанные в `reader`, не теряются.
    pub(crate) fn new(
        reader: BufReader<OwnedReadHalf>,
        opener: Box<dyn RecordOpener>,
        tuning: &Tuning,
        role: Role,
    ) -> Self {
        let read_limit = tuning.read_buffer_bytes.max(FRAME_HEADER_LEN);
        let read_chunk = INITIAL_READ_BYTES.min(read_limit);
        let mut buf = reader.buffer().to_vec();
        let end = buf.len();
        buf.resize(end.max(read_chunk), 0);
        Self {
            reader: reader.into_inner(),
            opener,
            buf,
            pos: 0,
            end,
            ready: VecDeque::new(),
            pending: None,
            read_chunk,
            read_limit,
            crypto_threads: tuning.crypto_threads.max(1),
            pool: parallel::pool(tuning.crypto_threads, role),
            offsets: Vec::new(),
            lens: Vec::new(),
        }
    }

    pub async fn receive(&mut self) -> Result<Incoming<'_>, Error> {
        loop {
            if let Some(opened) = self.ready.pop_front() {
                return Ok(match opened {
                    Opened::Message(range) => Incoming::Message(&self.buf[range]),
                    Opened::Closed => Incoming::Closed,
                });
            }
            if let Some(e) = self.pending.take() {
                return Err(e);
            }
            self.fill().await?;
            self.open_available()?;
        }
    }

    /// Заголовок кадра в `buf[at..]`, если он уже прочитан.
    fn header_at(&self, at: usize) -> Result<Option<(FrameKind, usize)>, Error> {
        if self.end - at < FRAME_HEADER_LEN {
            return Ok(None);
        }
        parse_header(self.buf[at..at + FRAME_HEADER_LEN].try_into().unwrap()).map(Some)
    }

    /// Читать сокет, пока в буфере нет хотя бы одного целого кадра.
    async fn fill(&mut self) -> Result<(), Error> {
        loop {
            let need = match self.header_at(self.pos)? {
                Some((_, len)) if self.end - self.pos >= FRAME_HEADER_LEN + len => return Ok(()),
                Some((_, len)) => FRAME_HEADER_LEN + len,
                None => FRAME_HEADER_LEN,
            };
            // Недочитанный хвост — в начало буфера; ready пуста, сдвигать можно.
            if self.pos > 0 {
                self.buf.copy_within(self.pos..self.end, 0);
                self.end -= self.pos;
                self.pos = 0;
            }
            let size = need.max(self.read_chunk);
            if self.buf.len() < size {
                self.buf.resize(size, 0);
            }
            let room = self.buf.len() - self.end;
            let n = self.reader.read(&mut self.buf[self.end..]).await?;
            if n == room && self.read_chunk < self.read_limit {
                // Данные идут потоком: в следующий раз читать вдвое больше.
                self.read_chunk = (self.read_chunk * 2).min(self.read_limit);
            }
            if n == 0 {
                return Err(if self.end == 0 {
                    Error::ConnectionClosed
                } else {
                    Error::Malformed("connection closed in the middle of a frame".into())
                });
            }
            self.end += n;
        }
    }

    /// Открыть все целые кадры Record подряд от `pos` и поставить в `ready`.
    /// Первый кадр уже прочитан целиком (после [`Self::fill`]).
    fn open_available(&mut self) -> Result<(), Error> {
        let (kind, len) = self.header_at(self.pos)?.expect("a whole frame");
        if kind != FrameKind::Record {
            let payload = self.pos + FRAME_HEADER_LEN..self.pos + FRAME_HEADER_LEN + len;
            self.pos = payload.end;
            return Err(match kind {
                FrameKind::Alert => alert_error(&self.buf[payload]),
                other => Error::Unexpected(format!("{} after handshake", other.name())),
            });
        }

        // Пачка: подряд идущие целые кадры Record.
        self.offsets.clear();
        self.lens.clear();
        let mut at = self.pos;
        while let Ok(Some((FrameKind::Record, len))) = self.header_at(at) {
            if self.end - at < FRAME_HEADER_LEN + len {
                break;
            }
            self.offsets.push(at + FRAME_HEADER_LEN - self.pos);
            self.lens.push(len);
            at += FRAME_HEADER_LEN + len;
        }
        let region = self.pos..at;
        let base = self.opener.next_seq();
        let total = at - self.pos;
        let (offsets, lens) = (&self.offsets, &self.lens);
        let opener: &dyn RecordOpener = &*self.opener;
        // Открыть кадры одного куска; результат — тип записи и длина открытого текста.
        let open = |first: usize, local: &[usize], chunk: &mut [u8]| {
            local
                .iter()
                .enumerate()
                .map(|(j, &o)| {
                    let i = first + j;
                    opener
                        .open_in_place_at(base + i as u64, &mut chunk[o..o + lens[i]])
                        .map(|(content, data)| (content, data.len()))
                })
                .collect::<Vec<_>>()
        };
        let helpers = parallel::helpers(self.pool, self.crypto_threads, total);
        let results: Vec<Result<(ContentType, usize), Error>> = match helpers {
            Some(helpers) => {
                let frames = lens.iter().map(|l| FRAME_HEADER_LEN + l);
                let cuts = parallel::cut_frames(frames, total, helpers.parts());
                let chunks = &mut self.buf[region.clone()];
                parallel::for_each_chunk(&helpers, chunks, offsets, &cuts, open)
                    .into_iter()
                    .flatten()
                    .collect()
            }
            None => open(0, offsets, &mut self.buf[region.clone()]),
        };

        // Отдать по порядку до первой ошибки или Close; дальше сессия не читается.
        let mut opened = 0;
        for (i, result) in results.into_iter().enumerate() {
            let data = self.pos + self.offsets[i] + RECORD_HEADER_LEN;
            match result {
                Ok((ContentType::Data, n)) => {
                    self.ready.push_back(Opened::Message(data..data + n));
                    opened += 1;
                }
                Ok((ContentType::Close, _)) => {
                    self.ready.push_back(Opened::Closed);
                    opened += 1;
                    break;
                }
                Ok((ContentType::Auth, _)) => {
                    self.pending = Some(Error::Unexpected(
                        "authentication record after handshake".into(),
                    ));
                    break;
                }
                Err(e) => {
                    self.pending = Some(e);
                    break;
                }
            }
        }
        self.opener.skip(opened)?;
        self.pos = region.end;
        Ok(())
    }
}

/// Открытое уведомление об ошибке (причина обрезается до 1 КиБ).
pub(crate) fn alert_frame(reason: &str) -> Frame {
    let mut reason = reason.as_bytes().to_vec();
    reason.truncate(1024);
    Frame::new(FrameKind::Alert, reason)
}

pub(crate) fn alert_error(payload: &[u8]) -> Error {
    Error::PeerAlert(String::from_utf8_lossy(payload).into_owned())
}
