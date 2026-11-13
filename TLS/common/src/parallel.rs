//! Параллельная обработка пачки кадров: запечатывание при отправке и открытие
//! при приёме.
//!
//! Пул потоков свой на каждое число потоков и роль стороны (клиент, сервер), в нём
//! ровно `threads - 1` потоков: первый кусок считает вызывающий поток. Лишние
//! потоки пула не нужны: простаивающий поток rayon какое-то время крутится в
//! ожидании работы и отнимает процессор у других. Сервер со многими сессиями
//! делит один пул, а клиент и сервер в одном процессе (стенд `bench`) не мешают
//! друг другу, как два отдельных процесса.
//!
//! Перед разрезанием пачки сессия занимает свободные потоки пула ([`helpers`]) и
//! режет пачку на столько кусков, сколько потоков получила, плюс свой. Если пул
//! занят другими сессиями, она считает всё сама и никого не ждёт: иначе её куски
//! стояли бы в очереди пула за чужими (под нагрузкой с пулом из одного потока
//! поток падал на 38 %).
//!
//! Записи независимы: у каждой свой номер, IV и имитовставка. Поэтому пачку
//! можно разрезать по границам кадров на куски и обработать их в разных потоках.
//! Работает пул rayon: первый кусок выполняет вызывающий поток, остальные — пул.
//! Передача куска другому потоку стоит единиц микросекунд, поэтому пачка режется
//! только тогда, когда на каждый кусок приходится не меньше [`MIN_CHUNK_BYTES`].
//! Одиночные сообщения (пинг-понг, чат) обрабатываются как раньше, в своём потоке.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use rayon::ThreadPool;

use crate::session::Role;

/// Пул потоков криптографии и число его свободных потоков.
pub(crate) struct CryptoPool {
    pool: ThreadPool,
    free: AtomicUsize,
}

/// Занятые потоки пула; при удалении возвращаются.
pub(crate) struct Helpers {
    pool: &'static CryptoPool,
    count: usize,
}

impl Helpers {
    /// На сколько кусков резать пачку: по куску на поток пула и один свой.
    pub(crate) fn parts(&self) -> usize {
        self.count + 1
    }
}

impl Drop for Helpers {
    fn drop(&mut self) {
        self.pool.free.fetch_add(self.count, Ordering::Release);
    }
}

/// Пулы, созданные в процессе: (потоков на пачку, роль, пул).
static POOLS: Mutex<Vec<(usize, Role, &'static CryptoPool)>> = Mutex::new(Vec::new());

/// Пул для `threads` потоков на пачку у стороны `role`; при `threads < 2` — нет.
pub(crate) fn pool(threads: usize, role: Role) -> Option<&'static CryptoPool> {
    if threads < 2 {
        return None;
    }
    let mut pools = POOLS.lock().unwrap();
    if let Some(&(_, _, pool)) = pools.iter().find(|(t, r, _)| *t == threads && *r == role) {
        return Some(pool);
    }
    let side = match role {
        Role::Client => "client",
        Role::Server => "server",
    };
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads - 1)
        .thread_name(move |i| format!("crypto-{side}-{i}"))
        .build()
        .expect("crypto thread pool");
    let pool: &'static CryptoPool = Box::leak(Box::new(CryptoPool {
        pool,
        free: AtomicUsize::new(threads - 1),
    }));
    pools.push((threads, role, pool));
    Some(pool)
}

/// Потоки пула для пачки из `bytes` байт при `threads` потоках на пачку: столько,
/// сколько выгодно (см. [`parts`]) и сколько сейчас свободно. `None` — считать
/// пачку в своём потоке.
pub(crate) fn helpers(
    pool: Option<&'static CryptoPool>,
    threads: usize,
    bytes: usize,
) -> Option<Helpers> {
    let pool = pool?;
    let want = parts(threads, bytes) - 1;
    let mut free = pool.free.load(Ordering::Relaxed);
    loop {
        let count = want.min(free);
        if count == 0 {
            return None;
        }
        match pool.free.compare_exchange_weak(
            free,
            free - count,
            Ordering::Acquire,
            Ordering::Relaxed,
        ) {
            Ok(_) => return Some(Helpers { pool, count }),
            Err(now) => free = now,
        }
    }
}

/// Наименьший кусок пачки, который выгодно отдать другому потоку.
/// Криптография 8 КиБ — около 15 мкс, передача потоку — единицы мкс.
pub const MIN_CHUNK_BYTES: usize = 8 * 1024;

/// На сколько кусков резать пачку из `bytes` байт при `threads` потоках.
pub(crate) fn parts(threads: usize, bytes: usize) -> usize {
    threads.min(bytes / MIN_CHUNK_BYTES).max(1)
}

/// Границы кусков: `lens` — длины кадров подряд, результат — номера кадров,
/// с которых начинаются куски 1..parts (куски примерно равны по байтам).
pub(crate) fn cut_frames(
    lens: impl Iterator<Item = usize>,
    total: usize,
    parts: usize,
) -> Vec<usize> {
    let mut cuts = Vec::with_capacity(parts.saturating_sub(1));
    let mut acc = 0;
    for (i, len) in lens.enumerate() {
        // Кадр i начинает кусок k, если до него набралось k/parts всех байт.
        let k = cuts.len() + 1;
        if k < parts && i > 0 && acc * parts >= total * k {
            cuts.push(i);
        }
        acc += len;
    }
    cuts
}

/// Обработать куски `buf` параллельно. `offsets[i]` — смещение кадра i в `buf`
/// (по возрастанию), `cuts` — кадры, с которых начинаются куски 1.. (из
/// [`cut_frames`]). `work(first_frame, chunk_offsets, chunk)` обрабатывает кусок:
/// смещения в нём уже отсчитаны от начала куска. Результаты кусков — по порядку.
pub(crate) fn for_each_chunk<T, F>(
    helpers: &Helpers,
    buf: &mut [u8],
    offsets: &[usize],
    cuts: &[usize],
    work: F,
) -> Vec<T>
where
    T: Send,
    F: Fn(usize, &[usize], &mut [u8]) -> T + Sync,
{
    // Куски: (номер первого кадра, номер за последним, срез буфера).
    let mut chunks = Vec::with_capacity(cuts.len() + 1);
    let mut rest = buf;
    let mut base = 0;
    let mut first = 0;
    for &cut in cuts.iter().chain(std::iter::once(&offsets.len())) {
        let end = if cut < offsets.len() {
            offsets[cut]
        } else {
            base + rest.len()
        };
        let (chunk, tail) = rest.split_at_mut(end - base);
        chunks.push((first, cut, base, chunk));
        rest = tail;
        base = end;
        first = cut;
    }

    let mut results: Vec<Option<T>> = (0..chunks.len()).map(|_| None).collect();
    let run = |first: usize, last: usize, base: usize, chunk: &mut [u8]| {
        let local: Vec<usize> = offsets[first..last].iter().map(|o| o - base).collect();
        work(first, &local, chunk)
    };
    debug_assert!(chunks.len() <= helpers.parts());
    helpers.pool.pool.in_place_scope(|scope| {
        let mut slots = results.iter_mut();
        let mut chunks = chunks.into_iter();
        let (head_slot, head) = (slots.next(), chunks.next());
        for (slot, (first, last, base, chunk)) in slots.zip(chunks) {
            let run = &run;
            scope.spawn(move |_| *slot = Some(run(first, last, base, chunk)));
        }
        if let (Some(slot), Some((first, last, base, chunk))) = (head_slot, head) {
            *slot = Some(run(first, last, base, chunk));
        }
    });
    results
        .into_iter()
        .map(|r| r.expect("chunk result"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cuts_split_by_bytes() {
        // 8 кадров по 10 байт на 4 куска — по 2 кадра.
        assert_eq!(cut_frames([10; 8].into_iter(), 80, 4), vec![2, 4, 6]);
        // Один кусок — без границ.
        assert!(cut_frames([10; 8].into_iter(), 80, 1).is_empty());
        // Большой первый кадр забирает свою долю целиком.
        assert_eq!(
            cut_frames([60, 10, 10, 10, 10].into_iter(), 100, 2),
            vec![1]
        );
    }

    #[test]
    fn chunks_see_their_own_frames() {
        let mut buf: Vec<u8> = (0..60).collect();
        let offsets = [0, 10, 20, 30, 40, 50];
        let cuts = [2, 4];
        let helpers = helpers(pool(3, Role::Client), 3, 1 << 20).unwrap();
        assert_eq!(helpers.parts(), 3);
        let out = for_each_chunk(
            &helpers,
            &mut buf,
            &offsets,
            &cuts,
            |first, local, chunk| {
                for &o in local {
                    chunk[o] = 200;
                }
                (first, local.to_vec(), chunk.len())
            },
        );
        assert_eq!(
            out,
            vec![
                (0, vec![0, 10], 20),
                (2, vec![0, 10], 20),
                (4, vec![0, 10], 20)
            ]
        );
        for o in offsets {
            assert_eq!(buf[o], 200);
        }
    }
}
