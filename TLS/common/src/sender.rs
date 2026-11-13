//! Отправляющая половина сессии: быстрый путь и очередь с пакетной записью.
//!
//! - Быстрый путь. Одиночное сообщение `send` сам запечатывает и пишет в сокет,
//!   без перехода в другую задачу: задержка та же, что у прямой записи.
//! - Очередь. Если писатель занят или сообщения идут пачкой, сообщение встаёт
//!   в очередь, а задача записи забирает всё накопившееся, запечатывает записи
//!   подряд в один буфер (до [`Tuning::write_batch_bytes`]) и отправляет его одним
//!   системным вызовом. Пока задача пишет, отправитель готовит следующие
//!   сообщения — получается конвейер.
//!
//! Большую пачку задача записи запечатывает в несколько потоков (см.
//! [`Tuning::crypto_threads`] и `crate::parallel`): кадры раскладываются по
//! заранее посчитанным местам в буфере, у каждого свой номер записи.
//!
//! Пачка распознаётся по паузе: если `send` вызван меньше чем через [`Tuning::burst_gap`]
//! после возврата предыдущего, сообщения идут потоком и выгоднее очередь.
//! В пинг-понге и в чате пауза не меньше времени круга (десятки микросекунд).
//!
//! Порядок. Из очереди забирают только под замком писателя, а напрямую пишут
//! только под этим замком и только при пустой очереди. Поэтому сообщение не может
//! обогнать сообщение того же отправителя, ожидающее в очереди.
//!
//! Отмена. Future `send`, `close`, `abort` нельзя бросать посреди работы
//! (например, в ветке `select!`): кадр может оказаться записанным наполовину.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use tokio::io::AsyncWriteExt;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::sync::{Mutex, Notify, Semaphore};

use crate::Error;
use crate::frame::MAX_FRAME_PAYLOAD;
use crate::parallel;
use crate::record::{ContentType, RECORD_HEADER_LEN, RecordSealer};
use crate::session::{Role, alert_frame};
use crate::tuning::Tuning;

/// Наибольшая длина сообщения (с запасом на заголовок записи и имитовставку).
pub const MAX_MESSAGE_LEN: usize = MAX_FRAME_PAYLOAD - RECORD_HEADER_LEN - 256;

/// Писатель: сокет, запечатывание записей и буфер пакета.
struct Writer {
    stream: OwnedWriteHalf,
    sealer: Box<dyn RecordSealer>,
    out: Vec<u8>,
    /// Передача закрыта; дальше писать нельзя.
    done: bool,
}

struct Shared {
    writer: Mutex<Writer>,
    queue: StdMutex<VecDeque<Vec<u8>>>,
    /// Свободные места в очереди.
    space: Semaphore,
    /// В очереди что-то появилось или сессия закрывается.
    ready: Notify,
    /// Закрыта с нашей стороны (или упала запись в сокет).
    closed: AtomicBool,
    /// Все дескрипторы отправителя удалены.
    abandoned: AtomicBool,
    /// Начало отсчёта для `last_send`.
    epoch: Instant,
    /// Когда вернулся предыдущий `send` (нс от `epoch`).
    last_send: AtomicU64,
    /// Предел пакета записи, байт.
    batch_bytes: usize,
    /// Порог распознавания пачки, нс.
    burst_gap_ns: u64,
    /// Потоков на запечатывание одной пачки.
    crypto_threads: usize,
    /// Пул для кусков пачки (нет при одном потоке).
    pool: Option<&'static parallel::CryptoPool>,
}

impl Shared {
    fn now(&self) -> u64 {
        self.epoch.elapsed().as_nanos() as u64
    }

    /// Идёт ли пачка: предыдущий `send` вернулся только что.
    fn in_burst(&self) -> bool {
        let gap = self
            .now()
            .saturating_sub(self.last_send.load(Ordering::Relaxed));
        gap < self.burst_gap_ns
    }
}

/// Отправляющая половина. Клоны разделяют одну очередь и одного писателя.
#[derive(Clone)]
pub struct SessionSender {
    handle: Arc<Handle>,
}

/// Владелец, которого разделяют клоны; удаление последнего клона завершает задачу записи.
struct Handle {
    shared: Arc<Shared>,
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.shared.abandoned.store(true, Ordering::SeqCst);
        self.shared.ready.notify_one();
    }
}

fn session_closed() -> Error {
    Error::Other("session is closed".into())
}

impl SessionSender {
    pub(crate) fn spawn(
        stream: OwnedWriteHalf,
        sealer: Box<dyn RecordSealer>,
        tuning: &Tuning,
        role: Role,
    ) -> Self {
        let batch_bytes = tuning.write_batch_bytes.max(1);
        let queue_len = tuning.send_queue_len.max(1);
        let shared = Arc::new(Shared {
            writer: Mutex::new(Writer {
                stream,
                sealer,
                // Растёт по мере надобности: короткой сессии большой буфер не нужен.
                out: Vec::new(),
                done: false,
            }),
            queue: StdMutex::new(VecDeque::with_capacity(queue_len)),
            space: Semaphore::new(queue_len),
            ready: Notify::new(),
            closed: AtomicBool::new(false),
            abandoned: AtomicBool::new(false),
            epoch: Instant::now(),
            last_send: AtomicU64::new(0),
            batch_bytes,
            burst_gap_ns: tuning.burst_gap.as_nanos() as u64,
            crypto_threads: tuning.crypto_threads.max(1),
            pool: parallel::pool(tuning.crypto_threads, role),
        });
        tokio::spawn(write_task(shared.clone()));
        Self {
            handle: Arc::new(Handle { shared }),
        }
    }

    fn shared(&self) -> &Shared {
        &self.handle.shared
    }

    /// Отправить сообщение: одиночное — сразу, пачку — через очередь.
    pub async fn send(&self, data: impl Into<Vec<u8>>) -> Result<(), Error> {
        let shared = self.shared();
        let result = self.send_inner(data.into()).await;
        shared.last_send.store(shared.now(), Ordering::Relaxed);
        result
    }

    async fn send_inner(&self, data: Vec<u8>) -> Result<(), Error> {
        if data.len() > MAX_MESSAGE_LEN {
            return Err(Error::Other(format!(
                "message of {} bytes is too long",
                data.len()
            )));
        }
        let shared = self.shared();
        if self.is_closed() {
            return Err(session_closed());
        }

        let fast = if shared.in_burst() {
            None
        } else {
            shared.writer.try_lock().ok()
        };
        if let Some(mut w) = fast {
            if w.done {
                return Err(session_closed());
            }
            // Быстрый путь: запись без смены задачи. Если в очереди остались
            // более ранние сообщения, сначала уходят они (обычно очередь пуста).
            let w = &mut *w;
            let result = match shared.drain(w).await {
                Ok(()) => match w.sealer.seal_frame(ContentType::Data, &data, &mut w.out) {
                    Ok(()) => w.flush().await,
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            };
            if result.is_err() {
                shared.fail(w).await;
            }
            return result;
        }

        // Пачка или писатель занят: в очередь (ждём, если она полна).
        shared
            .space
            .acquire()
            .await
            .map_err(|_| session_closed())?
            .forget();
        shared.queue.lock().unwrap().push_back(data);
        shared.ready.notify_one();
        if self.is_closed() {
            return Err(session_closed());
        }
        Ok(())
    }

    /// Штатное завершение: отправить очередь, запись Close и закрыть передачу.
    pub async fn close(&self) -> Result<(), Error> {
        let shared = self.shared();
        if shared.closed.swap(true, Ordering::SeqCst) {
            return Err(session_closed());
        }
        let mut w = shared.writer.lock().await;
        if w.done {
            return Err(session_closed());
        }
        let mut result = shared.drain(&mut w).await;
        if result.is_ok() {
            let w = &mut *w;
            result = match w.sealer.seal_frame(ContentType::Close, &[], &mut w.out) {
                Ok(()) => w.flush().await,
                Err(e) => Err(e),
            };
        }
        shared.finish(&mut w).await;
        result
    }

    /// Разрыв из-за ошибки: открытое уведомление с причиной и закрытие.
    /// Сообщения, ещё стоящие в очереди, отбрасываются.
    pub async fn abort(&self, reason: &str) {
        let shared = self.shared();
        if shared.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let mut w = shared.writer.lock().await;
        if !w.done {
            alert_frame(reason).encode_into(&mut w.out);
            let _ = w.flush().await;
        }
        shared.finish(&mut w).await;
    }

    /// Закрытие без уведомления (собеседник уже завершил сессию).
    pub async fn shutdown(&self) {
        let shared = self.shared();
        if shared.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let mut w = shared.writer.lock().await;
        shared.finish(&mut w).await;
    }

    /// Закрыта ли сессия с нашей стороны (или упала запись в сокет).
    pub fn is_closed(&self) -> bool {
        self.shared().closed.load(Ordering::SeqCst)
    }
}

impl Writer {
    /// Отправка накопленного буфера одним вызовом.
    async fn flush(&mut self) -> Result<(), Error> {
        let result = self.stream.write_all(&self.out).await;
        self.out.clear();
        Ok(result?)
    }
}

impl Shared {
    /// Отправка всей очереди пакетами. Вызывается только под замком писателя.
    async fn drain(&self, w: &mut Writer) -> Result<(), Error> {
        let mut batch = Vec::new();
        loop {
            // Набрать пачку до предела пакета.
            let mut bytes = w.out.len();
            while bytes < self.batch_bytes {
                let Some(data) = self.queue.lock().unwrap().pop_front() else {
                    break;
                };
                bytes += w.sealer.frame_len(data.len());
                batch.push(data);
            }
            self.space.add_permits(batch.len());
            self.seal_batch(w, &batch)?;
            batch.clear();
            if w.out.is_empty() {
                return Ok(());
            }
            w.flush().await?;
        }
    }

    /// Запечатать сообщения пачки в буфер писателя: большую пачку — в несколько
    /// потоков, остальное — подряд в своём.
    fn seal_batch(&self, w: &mut Writer, batch: &[Vec<u8>]) -> Result<(), Error> {
        let Writer { sealer, out, .. } = w;
        let lens: Vec<usize> = batch.iter().map(|m| sealer.frame_len(m.len())).collect();
        let total: usize = lens.iter().sum();
        let Some(helpers) = parallel::helpers(self.pool, self.crypto_threads, total) else {
            for data in batch {
                sealer.seal_frame(ContentType::Data, data, out)?;
            }
            return Ok(());
        };
        let base = sealer.next_seq();
        let start = out.len();
        out.resize(start + total, 0);
        let offsets: Vec<usize> = lens
            .iter()
            .scan(0, |at, len| {
                let o = *at;
                *at += len;
                Some(o)
            })
            .collect();
        let cuts = parallel::cut_frames(lens.iter().copied(), total, helpers.parts());
        let sealer_ref: &dyn RecordSealer = &**sealer;
        let results = parallel::for_each_chunk(
            &helpers,
            &mut out[start..],
            &offsets,
            &cuts,
            |first, local, chunk| -> Result<(), Error> {
                for (j, &o) in local.iter().enumerate() {
                    let i = first + j;
                    sealer_ref.seal_frame_at(
                        base + i as u64,
                        ContentType::Data,
                        &batch[i],
                        &mut chunk[o..o + lens[i]],
                    )?;
                }
                Ok(())
            },
        );
        if let Some(e) = results.into_iter().find_map(Result::err) {
            out.truncate(start);
            return Err(e);
        }
        sealer.skip(batch.len() as u64)
    }

    /// Закрыть передачу и разбудить всех, кто ждёт места в очереди.
    async fn finish(&self, w: &mut Writer) {
        if !w.done {
            w.done = true;
            let _ = w.stream.shutdown().await;
        }
        self.closed.store(true, Ordering::SeqCst);
        self.queue.lock().unwrap().clear();
        self.space.close();
        self.ready.notify_one();
    }

    /// Ошибка записи: сессия дальше непригодна.
    async fn fail(&self, w: &mut Writer) {
        w.out.clear();
        self.finish(w).await;
    }
}

/// Задача записи: отправляет то, что встало в очередь, пока писатель был занят.
async fn write_task(shared: Arc<Shared>) {
    loop {
        shared.ready.notified().await;
        let mut w = shared.writer.lock().await;
        if w.done {
            return;
        }
        if shared.drain(&mut w).await.is_err() {
            shared.fail(&mut w).await;
            return;
        }
        if shared.abandoned.load(Ordering::SeqCst) {
            // Дескрипторов больше нет, очередь отправлена: закрываем передачу.
            shared.finish(&mut w).await;
            return;
        }
    }
}
