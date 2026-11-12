//! Профилирование сценариев замеров сэмплирующим профайлером (pprof-rs).
//!
//! Таймер ITIMER_PROF прерывает процесс с заданной частотой и снимает стек вызовов
//! того потока, который в этот момент тратит процессорное время (своё или ядра).
//! Сэмплы раскладываются по категориям по первой узнаваемой функции от вершины
//! стека, а полный профиль сохраняется во flamegraph (SVG).

use std::collections::HashMap;
use std::fs::File;
use std::path::PathBuf;
use std::sync::Arc;

use bench::scenarios;
use bench::setup::Peers;
use clap::{Parser, ValueEnum};
use common::crypto::SuiteId;

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Scenario {
    /// Record layer in memory: seal + open (crypto only)
    Record,
    /// Stream of 1 KiB messages over loopback
    Stream,
    /// Ping-pong of single messages over loopback
    Pingpong,
    /// Sequential handshakes (connect, handshake, close)
    Handshake,
    /// All of the above
    All,
}

#[derive(Parser)]
#[command(about = "Profile SecureChat benchmark scenarios and write flamegraphs")]
struct Args {
    #[arg(value_enum, default_value = "all")]
    scenario: Scenario,
    /// Directory for flamegraph SVG files
    #[arg(long, default_value = "profiles")]
    out: PathBuf,
    /// Sampling frequency, Hz
    /// (ITIMER_PROF на Linux ограничен частотой таймера ядра, обычно ~1000 Гц.)
    #[arg(long, default_value_t = 999)]
    frequency: i32,
    /// Cipher suite for the handshake scenario
    #[arg(long, default_value = "x25519")]
    suite: SuiteId,
}

/// Шаблон имени функции: точное имя (функции C из libc) или часть пути Rust.
enum Pat {
    Exact(&'static str),
    Part(&'static str),
}

use Pat::{Exact, Part};

/// Алгоритмы, которые узнаются по любому кадру стека: их внутренние функции
/// (умножение в поле, SHA-512 внутри Ed25519, SHA-3 внутри ML-KEM) общие с другими.
const ALGORITHMS: &[(&str, &[Pat])] = &[
    (
        "X25519 (Montgomery ladder)",
        &[Part("montgomery"), Part("x25519_dalek")],
    ),
    ("Ed25519 (sign, verify)", &[Part("ed25519_dalek")]),
    (
        "ML-KEM-768 (incl. SHA-3)",
        &[Part("ml_kem"), Part("module_lattice")],
    ),
];

/// Остальные категории. Стек просматривается от вершины (где был процессор)
/// к `main`, побеждает первый кадр, подошедший к какой-либо категории.
const CATEGORIES: &[(&str, &[Pat])] = &[
    (
        "SHA-512 (HMAC, HKDF, transcript)",
        &[Part("sha2::"), Part("hmac::"), Part("HmacSha512")],
    ),
    (
        "AES-256-CTR",
        &[Part("aes::"), Part("ctr::"), Part("Aes256Ctr")],
    ),
    (
        "kernel: send (write syscall)",
        &[
            Exact("send"),
            Exact("__send"),
            Exact("write"),
            Exact("__libc_write"),
            Exact("writev"),
            Exact("sendmsg"),
        ],
    ),
    (
        "kernel: receive (read syscall)",
        &[
            Exact("recv"),
            Exact("__libc_recv"),
            Exact("read"),
            Exact("__libc_read"),
            Exact("recvmsg"),
        ],
    ),
    ("kernel: epoll_wait", &[Exact("epoll_wait")]),
    (
        "kernel: connect/accept/close",
        &[
            Exact("connect"),
            Exact("__connect"),
            Exact("accept"),
            Exact("accept4"),
            Exact("shutdown"),
            Exact("close"),
            Exact("__close"),
        ],
    ),
    (
        "thread park/wake (futex)",
        &[
            Part("futex"),
            Part("park::wake"),
            Part("Inner>::park"),
            Part("Inner>::unpark"),
        ],
    ),
    (
        "memcpy/memset",
        &[Part("memcpy"), Part("memmove"), Part("memset")],
    ),
    (
        "allocator",
        &[
            Part("malloc"),
            Part("_int_free"),
            Exact("free"),
            Exact("cfree"),
            Part("__rust_alloc"),
            Part("__rust_dealloc"),
        ],
    ),
    ("clock (Instant::now)", &[Part("clock_gettime")]),
    ("tokio runtime", &[Part("tokio::")]),
];

fn matches(name: &str, patterns: &[Pat]) -> bool {
    patterns.iter().any(|p| match p {
        Exact(e) => name == *e,
        Part(part) => name.contains(part),
    })
}

/// Категория сэмпла по именам кадров (от вершины стека к `main`).
fn classify(names: &[String]) -> Option<&'static str> {
    ALGORITHMS
        .iter()
        .find(|(_, patterns)| names.iter().any(|n| matches(n, patterns)))
        .or_else(|| {
            names
                .iter()
                .find_map(|n| CATEGORIES.iter().find(|(_, patterns)| matches(n, patterns)))
        })
        .map(|(c, _)| *c)
}

/// Профилирование одного сценария: таблица категорий и flamegraph.
fn profile<F: FnOnce()>(name: &str, args: &Args, run: F) {
    let guard = pprof::ProfilerGuardBuilder::default()
        .frequency(args.frequency)
        .build()
        .expect("start profiler");
    run();
    let report = guard.report().build().expect("build report");

    let path = args.out.join(format!("{name}.svg"));
    let mut options = pprof::flamegraph::Options::default();
    options.title = format!("SecureChat: {name}");
    // Кадры уже 1 пикселя не рисуются: файл в разы меньше, картина та же.
    options.min_width = 1.0;
    let file = File::create(&path).expect("create flamegraph file");
    report
        .flamegraph_with_options(file, &mut options)
        .expect("write flamegraph");

    let mut totals: HashMap<&str, isize> = HashMap::new();
    let mut other: HashMap<String, isize> = HashMap::new();
    let mut all = 0;
    for (frames, &count) in &report.data {
        all += count;
        // frames.frames — от вершины стека (где был процессор) к main.
        let names: Vec<String> = frames.frames.iter().flatten().map(|s| s.name()).collect();
        let found = classify(&names);
        match found {
            Some(c) => *totals.entry(c).or_default() += count,
            None => {
                let leaf = frames
                    .frames
                    .first()
                    .and_then(|f| f.first())
                    .map_or_else(|| "?".to_string(), |s| s.name());
                *other.entry(leaf).or_default() += count;
            }
        }
    }
    let other_total: isize = other.values().sum();
    // PROFILE_DEBUG=1 — вывести самые частые стеки (для проверки категорий).
    if std::env::var_os("PROFILE_DEBUG").is_some() {
        let mut first: HashMap<String, isize> = HashMap::new();
        for (frames, &count) in &report.data {
            let names: Vec<String> = frames
                .frames
                .iter()
                .flatten()
                .map(|s| s.name())
                .take(6)
                .collect();
            *first.entry(names.join("  <-  ")).or_default() += count;
        }
        let mut v: Vec<_> = first.into_iter().collect();
        v.sort_by_key(|(_, n)| -n);
        for (f, n) in v.into_iter().take(25) {
            eprintln!("{n:>6}  {f}");
        }
    }

    println!(
        "\n### {name}: {all} samples, flamegraph: {}\n",
        path.display()
    );
    println!("| Category | Samples | Share |");
    println!("|----------|---------|-------|");
    let mut rows: Vec<_> = totals.into_iter().collect();
    rows.push(("other", other_total));
    rows.sort_by_key(|(_, n)| -n);
    for (c, n) in rows {
        if n > 0 {
            println!("| {c} | {n} | {:.1}% |", 100.0 * n as f64 / all as f64);
        }
    }
    let mut top: Vec<_> = other.into_iter().collect();
    top.sort_by_key(|(_, n)| -n);
    if !top.is_empty() {
        println!("\nTop uncategorized leaf functions:");
        for (f, n) in top.into_iter().take(8) {
            println!("  {n:>6}  {f}");
        }
    }
}

fn main() {
    let args = Args::parse();
    std::fs::create_dir_all(&args.out).expect("create output directory");
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let peers = Arc::new(Peers::new());
    let wants = |s: Scenario| args.scenario == Scenario::All || args.scenario == s;

    if wants(Scenario::Record) {
        scenarios::record(1024, 100_000);
        profile("record", &args, || {
            scenarios::record(1024, 1_000_000);
        });
    }
    if wants(Scenario::Stream) {
        rt.block_on(scenarios::stream(&peers, SuiteId::X25519, 1024, 100_000));
        profile("stream", &args, || {
            rt.block_on(scenarios::stream(&peers, SuiteId::X25519, 1024, 1_000_000));
        });
    }
    if wants(Scenario::Pingpong) {
        rt.block_on(scenarios::pingpong(&peers, SuiteId::X25519, 1024, 5_000));
        profile("pingpong", &args, || {
            rt.block_on(scenarios::pingpong(&peers, SuiteId::X25519, 1024, 100_000));
        });
    }
    if wants(Scenario::Handshake) {
        rt.block_on(scenarios::handshakes(peers.clone(), args.suite, 300, 1));
        let name = format!("handshake-{}", args.suite.cli_name());
        profile(&name, &args, || {
            rt.block_on(scenarios::handshakes(peers.clone(), args.suite, 5_000, 1));
        });
    }
}
