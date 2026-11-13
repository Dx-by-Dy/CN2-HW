//! Настраиваемые параметры ввода-вывода сессии.
//!
//! Значения по умолчанию подобраны замерами (`bench --batch ... --workers ...`,
//! см. `bench/README.md`); приложения берут [`Tuning::default`].

use std::time::Duration;

/// Сколько байт набирается в один системный вызов записи.
pub const WRITE_BATCH_BYTES: usize = 64 * 1024;
/// Ёмкость очереди отправки (сообщений); при заполнении `send` ждёт.
/// С 64 сообщений скорость на плато; 256 — запас вчетверо при вчетверо меньшем
/// худшем расходе памяти на сессию, чем у прежних 1024.
pub const SEND_QUEUE_LEN: usize = 256;
/// Пауза между вызовами `send`, меньше которой сообщения считаются пачкой.
/// Замеры: 1–10 мкс неразличимы, с 20 мкс одиночные сообщения пинг-понга
/// начинают уходить через очередь. 5 мкс — середина безопасного диапазона.
pub const BURST_GAP: Duration = Duration::from_micros(5);
/// Размер буфера чтения: много кадров за один системный вызов.
pub const READ_BUFFER_BYTES: usize = 64 * 1024;
/// Потоков на криптографию одной пачки кадров (1 — всё в своём потоке).
pub const CRYPTO_THREADS: usize = 1;
/// Пакет записи и буфер чтения при нескольких потоках криптографии: куски
/// крупнее, передач потокам и системных вызовов на сообщение меньше. 512 КиБ
/// против 64 КиБ — +23 % потока 1 КиБ при 6 потоках, дальше рост мал.
pub const PARALLEL_BATCH_BYTES: usize = 512 * 1024;
/// Очередь отправки при нескольких потоках криптографии: пачка мелких сообщений
/// не упирается в число мест (64 B: +24 % против 256). Худший расход памяти —
/// ёмкость × длина сообщения; правильнее ограничивать очередь в байтах.
pub const PARALLEL_QUEUE_LEN: usize = 1024;

/// Параметры ввода-вывода одной сессии.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tuning {
    /// Предел пакета записи, байт (см. [`WRITE_BATCH_BYTES`]).
    pub write_batch_bytes: usize,
    /// Ёмкость очереди отправки, сообщений (см. [`SEND_QUEUE_LEN`]).
    pub send_queue_len: usize,
    /// Порог распознавания пачки (см. [`BURST_GAP`]).
    pub burst_gap: Duration,
    /// Буфер чтения, байт (см. [`READ_BUFFER_BYTES`]).
    pub read_buffer_bytes: usize,
    /// Потоков на запечатывание или открытие одной пачки (см. [`CRYPTO_THREADS`]
    /// и `crate::parallel`).
    pub crypto_threads: usize,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            write_batch_bytes: WRITE_BATCH_BYTES,
            send_queue_len: SEND_QUEUE_LEN,
            burst_gap: BURST_GAP,
            read_buffer_bytes: READ_BUFFER_BYTES,
            crypto_threads: CRYPTO_THREADS,
        }
    }
}

impl Tuning {
    /// Параметры для `threads` потоков криптографии на пачку. При нескольких
    /// потоках пакет записи и буфер чтения не меньше [`PARALLEL_BATCH_BYTES`],
    /// очередь не меньше [`PARALLEL_QUEUE_LEN`] (замеры — в `bench/README.md`).
    pub fn with_crypto_threads(self, threads: usize) -> Self {
        let mut t = Self {
            crypto_threads: threads,
            ..self
        };
        if threads > 1 {
            t.write_batch_bytes = t.write_batch_bytes.max(PARALLEL_BATCH_BYTES);
            t.read_buffer_bytes = t.read_buffer_bytes.max(PARALLEL_BATCH_BYTES);
            t.send_queue_len = t.send_queue_len.max(PARALLEL_QUEUE_LEN);
        }
        t
    }

    /// Проверка: нулевой пакет или очередь означали бы вечное ожидание.
    pub fn validate(&self) -> Result<(), String> {
        if self.write_batch_bytes == 0
            || self.send_queue_len == 0
            || self.read_buffer_bytes == 0
            || self.crypto_threads == 0
        {
            return Err(
                "write batch, send queue, read buffer and crypto threads must be positive".into(),
            );
        }
        Ok(())
    }
}
