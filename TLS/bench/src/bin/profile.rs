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

use bench::rig::{Rig, RigConfig};
use bench::scenarios;
use bench::setup::{Peers, Protocol};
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
    /// Cipher suite for the handshake scenario (`all` profiles every suite)
    #[arg(long, default_value = "x25519")]
    suite: SuiteId,
    /// Protocol of the network scenarios: securechat (own) or tls (TLS 1.3, OpenSSL)
    #[arg(long, value_enum, default_value = "securechat")]
    protocol: Protocol,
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
    // TLS: внутренние функции libcrypto не видны, узнаются входы EVP.
    ("OpenSSL: Ed25519 verify", &[Exact("EVP_DigestVerify")]),
    ("OpenSSL: Ed25519 sign", &[Exact("EVP_DigestSign")]),
    (
        "OpenSSL: key exchange (keygen, derive, KEM)",
        &[
            Exact("EVP_PKEY_generate"),
            Exact("EVP_PKEY_keygen"),
            Exact("EVP_PKEY_derive"),
            Exact("EVP_PKEY_encapsulate"),
            Exact("EVP_PKEY_decapsulate"),
        ],
    ),
    (
        "OpenSSL: AES-256-GCM (records)",
        &[
            Exact("EVP_EncryptUpdate"),
            Exact("EVP_DecryptUpdate"),
            Exact("EVP_EncryptFinal_ex"),
            Exact("EVP_DecryptFinal_ex"),
        ],
    ),
    (
        "OpenSSL: certificate compression (zlib)",
        &[Exact("compress2"), Exact("uncompress")],
    ),
];

/// Остальные категории. Стек просматривается от вершины (где был процессор)
/// к `main`, побеждает первый кадр, подошедший к какой-либо категории.
const CATEGORIES: &[(&str, &[Pat])] = &[
    (
        "SHA-512 (HMAC, HKDF, transcript)",
        &[
            Part("sha2::"),
            Part("hmac::"),
            Part("HmacSha512"),
            Part("SHA512_"),
            Part("HMAC_"),
        ],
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
    (
        "OpenSSL: other (TLS state machine, records)",
        &[Part("openssl::ssl::"), Part("tokio_openssl::")],
    ),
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

/// Flamegraph с читаемыми подписями: короткие имена, без служебных кадров.
/// Ширина прямоугольника — доля сэмплов, поэтому подгонять её под подпись нельзя;
/// вместо этого укорачиваются подписи и убираются лишние этажи стека.
fn write_flamegraph(report: &pprof::Report, name: &str, path: &std::path::Path) {
    let mut folded: HashMap<String, isize> = HashMap::new();
    for (frames, &count) in &report.data {
        // От main к вершине стека.
        let names: Vec<String> = frames
            .frames
            .iter()
            .flatten()
            .map(|s| s.name())
            .rev()
            .collect();
        *folded.entry(fold_stack(&names)).or_default() += count;
    }
    let lines: Vec<String> = folded
        .iter()
        .map(|(stack, n)| format!("{stack} {n}"))
        .collect();

    let mut options = pprof::flamegraph::Options::default();
    options.title = format!("SecureChat: {name}");
    options.subtitle = Some(
        "Box width = share of CPU samples. Open the SVG in a browser and click a box to zoom."
            .into(),
    );
    options.image_width = Some(1800);
    // Прямоугольники уже 0,5 пикселя не рисуются: файл меньше, картина та же.
    options.min_width = 0.5;
    let file = File::create(path).expect("create flamegraph file");
    pprof::flamegraph::from_lines(&mut options, lines.iter().map(String::as_str), file)
        .expect("write flamegraph");
}

/// Стек в формате collapsed stacks (`a;b;c`) с короткими именами.
fn fold_stack(root_to_leaf: &[String]) -> String {
    // Служебные кадры у основания (запуск потока, main, catch_unwind) не нужны:
    // стек начинается с первого кадра нашего кода, если он есть.
    let start = root_to_leaf
        .iter()
        .position(|n| n.contains("bench::scenarios") || n.contains("common::"))
        .or_else(|| root_to_leaf.iter().position(|n| n.contains("tokio::")))
        .unwrap_or(0);
    let mut out: Vec<String> = Vec::new();
    for name in &root_to_leaf[start..] {
        let Some(short) = short_name(name) else {
            continue;
        };
        // Цепочка кадров tokio сворачивается в один.
        let short = if name.contains("tokio::") {
            "[tokio runtime]".to_string()
        } else {
            short
        };
        if out.last() != Some(&short) {
            out.push(short);
        }
    }
    if out.is_empty() {
        out.push(
            root_to_leaf
                .last()
                .and_then(|n| short_name(n))
                .unwrap_or_else(|| "?".into()),
        );
    }
    out.join(";")
}

/// Короткое имя функции или `None` для встроенных вспомогательных функций языка.
fn short_name(name: &str) -> Option<String> {
    const HELPERS: &[&str] = &[
        "core::", "<core::", "<u8>", "<u64>", "<usize>", "<*", "<[", "<&",
    ];
    if HELPERS.iter().any(|h| name.starts_with(h)) {
        return None;
    }
    // `<Type<..> as Trait<..>>::method` → `Type::method`.
    let mut s = name.to_string();
    if s.starts_with('<')
        && let Some(end) = matching_angle(&s)
    {
        let inner = &s[1..end];
        let ty = inner.split(" as ").next().unwrap_or(inner);
        s = format!("{ty}{}", &s[end + 1..]);
    }
    let mut plain = String::new();
    let mut depth = 0usize;
    let mut prev = ' ';
    for c in s.chars() {
        match c {
            '<' => depth += 1,
            '>' if prev != '-' && depth > 0 => depth -= 1,
            _ if depth == 0 => plain.push(c),
            _ => {}
        }
        prev = c;
    }
    // Без замыканий, ссылок и длинного пути модулей: последние два сегмента.
    let segments: Vec<&str> = plain
        .trim_start_matches("&mut ")
        .trim_start_matches('&')
        .trim_start_matches("dyn ")
        .split("::")
        .filter(|seg| !seg.starts_with('{') && !seg.is_empty())
        .collect();
    let keep = segments.len().saturating_sub(2);
    Some(segments[keep..].join("::"))
}

/// Индекс `>`, закрывающего первую `<`.
fn matching_angle(s: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut prev = ' ';
    for (i, c) in s.char_indices() {
        match c {
            '<' => depth += 1,
            '>' if prev != '-' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        prev = c;
    }
    None
}

/// Профилирование одного сценария: таблица категорий и flamegraph.
fn profile<F: FnOnce()>(name: &str, args: &Args, run: F) -> String {
    let guard = pprof::ProfilerGuardBuilder::default()
        .frequency(args.frequency)
        .build()
        .expect("start profiler");
    run();
    let report = guard.report().build().expect("build report");

    // Профили TLS — с приставкой, чтобы не затирать профили SecureChat.
    let name = &match args.protocol {
        Protocol::Securechat => name.to_string(),
        Protocol::Tls => format!("tls-{name}"),
    };
    let path = args.out.join(format!("{name}.svg"));
    write_flamegraph(&report, name, &path);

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

    use std::fmt::Write as _;
    let mut md = String::new();
    let _ = writeln!(md, "### {name}: {all} samples, flamegraph `{name}.svg`\n");
    let _ = writeln!(md, "| Category | Samples | Share |");
    let _ = writeln!(md, "|----------|---------|-------|");
    let mut rows: Vec<_> = totals.into_iter().collect();
    rows.push(("other", other_total));
    rows.sort_by_key(|(_, n)| -n);
    for (c, n) in rows {
        if n > 0 {
            let share = 100.0 * n as f64 / all as f64;
            let _ = writeln!(md, "| {c} | {n} | {share:.1}% |");
        }
    }
    println!("\n{md}");
    let mut top: Vec<_> = other.into_iter().collect();
    top.sort_by_key(|(_, n)| -n);
    if !top.is_empty() {
        println!("Top uncategorized leaf functions:");
        for (f, n) in top.into_iter().take(8) {
            println!("  {n:>6}  {f}");
        }
    }
    md
}

fn main() {
    let args = Args::parse();
    std::fs::create_dir_all(&args.out).expect("create output directory");
    let rig = Rig::new(RigConfig::default());
    let peers = Arc::new(Peers::new());
    let wants = |s: Scenario| args.scenario == Scenario::All || args.scenario == s;
    let mut summary = Vec::new();

    // Уровень записей в памяти — только собственного протокола (в TLS он внутри OpenSSL).
    if wants(Scenario::Record) && args.protocol == Protocol::Securechat {
        scenarios::record(1024, 100_000);
        summary.push(profile("record", &args, || {
            scenarios::record(1024, 1_000_000);
        }));
    }
    if wants(Scenario::Stream) {
        scenarios::stream(
            &rig,
            &peers,
            args.protocol,
            SuiteId::X25519,
            1024,
            100_000,
            1,
        );
        summary.push(profile("stream", &args, || {
            scenarios::stream(
                &rig,
                &peers,
                args.protocol,
                SuiteId::X25519,
                1024,
                1_000_000,
                1,
            );
        }));
    }
    if wants(Scenario::Pingpong) {
        scenarios::pingpong(&rig, &peers, args.protocol, SuiteId::X25519, 1024, 5_000);
        summary.push(profile("pingpong", &args, || {
            scenarios::pingpong(&rig, &peers, args.protocol, SuiteId::X25519, 1024, 100_000);
        }));
    }
    if wants(Scenario::Handshake) {
        // В режиме all — все наборы, иначе только выбранный.
        let suites = if args.scenario == Scenario::All {
            SuiteId::ALL.to_vec()
        } else {
            vec![args.suite]
        };
        for suite in suites {
            scenarios::handshakes(&rig, &peers, args.protocol, suite, 300, 1);
            let name = format!("handshake-{}", suite.cli_name());
            summary.push(profile(&name, &args, || {
                scenarios::handshakes(&rig, &peers, args.protocol, suite, 5_000, 1);
            }));
        }
    }

    // Сводка всех профилей одного запуска: числа в README берутся отсюда.
    if args.scenario == Scenario::All {
        let path = args.out.join(match args.protocol {
            Protocol::Securechat => "summary.md",
            Protocol::Tls => "summary-tls.md",
        });
        let command = match args.protocol {
            Protocol::Securechat => "target/profiling/profile all --out bench/profiles",
            Protocol::Tls => "target/profiling/profile all --protocol tls --out bench/profiles",
        };
        let text = format!(
            "# Profiles\n\nGenerated by `{command}`.\n\n{}",
            summary.join("\n")
        );
        std::fs::write(&path, text).expect("write summary");
        println!("Summary written to {}", path.display());
    }
}
