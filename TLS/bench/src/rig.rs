//! Стенд: рантаймы tokio клиента и сервера и параметры сессий.
//!
//! - `Split` (по умолчанию) — у каждой стороны свой рантайм на своих потоках,
//!   как у двух отдельных процессов `client` и `server`.
//! - `Shared` — обе стороны в одном рантайме.
//!
//! `workers = 1` — однопоточный рантайм (`current_thread`). `0` — логические
//! ядра делятся поровну между рантаймами: при `Split` каждой стороне половина,
//! при `Shared` единственному рантайму все. Так потоков всего столько же,
//! сколько ядер, и стороны не вытесняют друг друга.

use std::fmt;
use std::str::FromStr;
use std::sync::mpsc;
use std::thread::JoinHandle;

use common::Tuning;
use tokio::runtime::{Builder, Handle, Runtime};
use tokio::sync::oneshot;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    Shared,
    Split,
}

impl FromStr for Layout {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "shared" => Ok(Self::Shared),
            "split" => Ok(Self::Split),
            _ => Err(format!("unknown layout '{s}' (expected shared or split)")),
        }
    }
}

impl fmt::Display for Layout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Shared => "shared",
            Self::Split => "split",
        })
    }
}

/// Конфигурация стенда.
#[derive(Clone, Copy, Debug)]
pub struct RigConfig {
    pub layout: Layout,
    /// Рабочих потоков в каждом рантайме: 1 — `current_thread`, 0 — ядра
    /// поровну между рантаймами (см. [`RigConfig::threads`]).
    pub workers: usize,
    pub tuning: Tuning,
    /// Потоков криптографии на пачку у сервера, если не как у клиента.
    pub server_crypto: Option<usize>,
}

impl Default for RigConfig {
    fn default() -> Self {
        Self {
            layout: Layout::Split,
            workers: 0,
            tuning: Tuning::default(),
            server_crypto: None,
        }
    }
}

impl RigConfig {
    /// Рабочих потоков в каждом рантайме с учётом `workers = 0`.
    pub fn threads(&self) -> usize {
        if self.workers != 0 {
            return self.workers;
        }
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
        match self.layout {
            Layout::Shared => cpus,
            Layout::Split => (cpus / 2).max(1),
        }
    }
}

/// Рантайм, который крутится в своём потоке до удаления.
struct Driver {
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Driver {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn build(workers: usize) -> Runtime {
    let mut builder = if workers == 1 {
        Builder::new_current_thread()
    } else {
        let mut b = Builder::new_multi_thread();
        b.worker_threads(workers);
        b
    };
    builder.enable_all().build().expect("tokio runtime")
}

/// Запустить рантайм в отдельном потоке. Однопоточный рантайм выполняет задачи
/// только внутри `block_on`, поэтому поток держит его там до остановки.
fn drive(workers: usize, name: &str) -> (Handle, Driver) {
    let rt = build(workers);
    let handle = rt.handle().clone();
    let (stop, stopped) = oneshot::channel::<()>();
    let thread = std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            rt.block_on(async {
                let _ = stopped.await;
            });
        })
        .expect("runtime thread");
    (
        handle,
        Driver {
            stop: Some(stop),
            thread: Some(thread),
        },
    )
}

pub struct Rig {
    pub config: RigConfig,
    /// Рантайм клиентской стороны: здесь выполняется сам замер.
    pub client: Handle,
    /// Рантайм серверной стороны.
    pub server: Handle,
    _drivers: Vec<Driver>,
}

impl Rig {
    pub fn new(config: RigConfig) -> Self {
        let threads = config.threads();
        match config.layout {
            Layout::Shared => {
                let (handle, driver) = drive(threads, "bench-rt");
                Self {
                    config,
                    client: handle.clone(),
                    server: handle,
                    _drivers: vec![driver],
                }
            }
            Layout::Split => {
                let (client, c) = drive(threads, "bench-client");
                let (server, s) = drive(threads, "bench-server");
                Self {
                    config,
                    client,
                    server,
                    _drivers: vec![c, s],
                }
            }
        }
    }

    /// Параметры клиентской стороны.
    pub fn tuning(&self) -> Tuning {
        self.config.tuning
    }

    /// Параметры серверной стороны: те же, кроме потоков криптографии, если они заданы.
    pub fn server_tuning(&self) -> Tuning {
        let mut tuning = self.config.tuning;
        if let Some(n) = self.config.server_crypto {
            tuning.crypto_threads = n;
        }
        tuning
    }

    /// Выполнить замер в рантайме клиента и дождаться результата.
    ///
    /// Многопоточный рантайм: future выполняется в вызывающем потоке через
    /// `block_on`, как `main` под `#[tokio::main]` в программах `client` и
    /// `server`, а порождённые задачи — на рабочих потоках. Однопоточный:
    /// future становится задачей потока, который крутит рантайм.
    pub fn run<F>(&self, future: F) -> F::Output
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        if self.config.threads() != 1 {
            return self.client.block_on(future);
        }
        let (tx, rx) = mpsc::channel();
        self.client.spawn(async move {
            let _ = tx.send(future.await);
        });
        rx.recv().expect("benchmark task panicked")
    }
}
