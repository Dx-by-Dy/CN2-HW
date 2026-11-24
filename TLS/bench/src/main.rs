//! Замеры производительности защищённого чата (задание 3).
//!
//! Сервер и клиент работают в одном процессе и общаются через loopback;
//! процесс не перезапускается между соединениями и прогонами.
//!
//! Параметры стенда (`--layout`, `--workers`, `--batch`, ...) принимают списки
//! через запятую: замеры выполняются для каждой комбинации значений.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use clap::{Parser, ValueEnum};
use common::crypto::SuiteId;

use bench::rig::{Layout, Rig, RigConfig};
use bench::scenarios;
use bench::setup::{Peers, Protocol};
use bench::stats::{Row, Summary, print_table};

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Test {
    /// All tests
    All,
    /// (a) connections per second: connect, handshake, close
    Handshake,
    /// (b) messages per second within one connection
    Stream,
    /// Round-trip time of a single message (echo)
    Pingpong,
    /// Record layer in memory: seal + open, no network
    Record,
}

#[derive(Parser)]
#[command(about = "SecureChat performance benchmarks (loopback, one process)")]
struct Args {
    /// Which test to run
    #[arg(value_enum, default_value = "all")]
    test: Test,
    /// Protocols to measure, comma-separated: securechat (own), tls (TLS 1.3, OpenSSL).
    /// Rig options below (batch, buffers, queue, crypto threads) apply to securechat only
    #[arg(long, value_delimiter = ',', default_value = "securechat")]
    protocol: Vec<Protocol>,
    /// Cipher suite: x25519, mlkem768, hybrid or all (for tls: the key exchange group)
    #[arg(long, default_value = "all", value_parser = parse_suites)]
    suite: Suites,
    /// Measured runs per test
    #[arg(long, default_value_t = 5)]
    runs: usize,
    /// Warm-up runs before measuring (not counted)
    #[arg(long, default_value_t = 3)]
    warmup: usize,
    /// Keep warming up until this many seconds have passed since the start
    /// of the process (the CPU needs time to leave power-saving states)
    #[arg(long, default_value_t = 3.0)]
    warmup_secs: f64,
    /// Connections / messages / rounds per run (default depends on the test)
    #[arg(long)]
    count: Option<usize>,
    /// Message size in bytes
    #[arg(long, default_value_t = 1024)]
    size: usize,
    /// Concurrent clients in the handshake test, concurrent connections in the stream test
    #[arg(long, default_value_t = 1)]
    parallel: usize,
    /// Runtime layout: split (a runtime per peer) or shared (both peers in one runtime)
    #[arg(long, value_delimiter = ',', default_value = "split")]
    layout: Vec<Layout>,
    /// Worker threads per runtime: 1 = current_thread, 0 = CPUs split evenly
    /// between the runtimes (half each with split, all with shared)
    #[arg(long, value_delimiter = ',', default_value = "0")]
    workers: Vec<usize>,
    /// Write batch limit in bytes (suffixes K, M) [default: 64K]
    #[arg(long, value_delimiter = ',', value_parser = parse_bytes)]
    batch: Vec<usize>,
    /// Read buffer size in bytes (suffixes K, M) [default: 64K]
    #[arg(long, value_delimiter = ',', value_parser = parse_bytes)]
    read_buffer: Vec<usize>,
    /// Burst detection gap in microseconds [default: 5]
    #[arg(long, value_delimiter = ',')]
    burst_gap: Vec<u64>,
    /// Send queue capacity in messages [default: 256]
    #[arg(long, value_delimiter = ',')]
    queue: Vec<usize>,
    /// Threads that seal or open one batch of records; more than 1 also enlarges the batch,
    /// read buffer and queue unless they are given explicitly [default: 1]
    #[arg(long, value_delimiter = ',')]
    crypto_threads: Vec<usize>,
    /// Crypto threads of the server side, if different [default: as --crypto-threads]
    #[arg(long = "server-crypto-threads", value_delimiter = ',')]
    server_crypto: Vec<usize>,
}

/// Размер в байтах: `4096`, `16K`, `1M`.
fn parse_bytes(s: &str) -> Result<usize, String> {
    let (digits, unit) = match s.as_bytes().last() {
        Some(b'K' | b'k') => (&s[..s.len() - 1], 1024),
        Some(b'M' | b'm') => (&s[..s.len() - 1], 1024 * 1024),
        _ => (s, 1),
    };
    let n: usize = digits.parse().map_err(|_| format!("invalid size '{s}'"))?;
    match n.checked_mul(unit) {
        Some(v) if v > 0 => Ok(v),
        _ => Err(format!("size '{s}' must be positive and fit in usize")),
    }
}

fn bytes(n: usize) -> String {
    match n {
        n if n % (1024 * 1024) == 0 => format!("{}M", n / (1024 * 1024)),
        n if n % 1024 == 0 => format!("{}K", n / 1024),
        n => n.to_string(),
    }
}

/// Перебор параметров стенда. Каждый параметр со списком значений умножает
/// набор конфигураций, незаданный остаётся значением по умолчанию. В подпись
/// конфигурации попадают только параметры, у которых значений больше одного.
struct Grid(Vec<(RigConfig, Vec<String>)>);

impl Grid {
    fn new() -> Self {
        Self(vec![(RigConfig::default(), Vec::new())])
    }

    fn vary<T: Copy>(
        self,
        name: &str,
        values: &[T],
        show: impl Fn(T) -> String,
        set: impl Fn(&mut RigConfig, T),
    ) -> Self {
        if values.is_empty() {
            return self;
        }
        let mut out = Vec::with_capacity(self.0.len() * values.len());
        for (config, label) in self.0 {
            for &value in values {
                let mut config = config;
                set(&mut config, value);
                let mut label = label.clone();
                if values.len() > 1 {
                    label.push(format!("{name}={}", show(value)));
                }
                out.push((config, label));
            }
        }
        Self(out)
    }

    fn into_configs(self) -> Vec<(RigConfig, String)> {
        self.0
            .into_iter()
            .map(|(config, label)| (config, label.join(" ")))
            .collect()
    }
}

/// Подпись значения параметра в колонке `Config`.
fn show<T: ToString>(v: T) -> String {
    v.to_string()
}

fn micros(v: u64) -> String {
    format!("{v}us")
}

/// Все комбинации параметров стенда и подпись для каждой. Это таблица
/// параметров, поэтому выровнена вручную. Потоки криптографии идут раньше
/// пакета, буфера и очереди: их значения по умолчанию для нескольких потоков
/// другие, а заданные явно должны применяться поверх.
#[rustfmt::skip]
fn configs(args: &Args) -> Vec<(RigConfig, String)> {
    let a = args;
    let us = Duration::from_micros;
    let crypto = |c: &mut RigConfig, v| c.tuning = c.tuning.with_crypto_threads(v);
    Grid::new()
        .vary("layout",        &a.layout,         show,   |c, v| c.layout = v)
        .vary("workers",       &a.workers,        show,   |c, v| c.workers = v)
        .vary("crypto",        &a.crypto_threads, show,   crypto)
        .vary("batch",         &a.batch,          bytes,  |c, v| c.tuning.write_batch_bytes = v)
        .vary("read",          &a.read_buffer,    bytes,  |c, v| c.tuning.read_buffer_bytes = v)
        .vary("gap",           &a.burst_gap,      micros, |c, v| c.tuning.burst_gap = us(v))
        .vary("queue",         &a.queue,          show,   |c, v| c.tuning.send_queue_len = v)
        .vary("server-crypto", &a.server_crypto,  show,   |c, v| c.server_crypto = Some(v))
        .into_configs()
}

#[derive(Clone)]
struct Suites {
    list: Vec<SuiteId>,
    all: bool,
}

fn parse_suites(s: &str) -> Result<Suites, String> {
    if s.eq_ignore_ascii_case("all") {
        Ok(Suites {
            list: SuiteId::ALL.to_vec(),
            all: true,
        })
    } else {
        Ok(Suites {
            list: vec![s.parse()?],
            all: false,
        })
    }
}

/// Момент запуска процесса: от него отсчитывается `--warmup-secs`.
static STARTED: OnceLock<Instant> = OnceLock::new();

/// Выполнить `warmup + runs` прогонов, печатая каждый, и вернуть сводку по измеренным.
///
/// Разогрев длится не меньше `--warmup` прогонов и, пока с запуска процесса
/// не прошло `--warmup-secs`, продолжается. После простоя процессор выходит
/// из энергосберегающих состояний не сразу: при частых пробуждениях
/// (последовательные рукопожатия) первые 1–1,5 с идут на 15 % медленнее.
fn measure(label: &str, unit: &str, args: &Args, mut run: impl FnMut() -> f64) -> Summary {
    let started = *STARTED.get_or_init(Instant::now);
    let min_warmup = Duration::from_secs_f64(args.warmup_secs);
    let mut i = 0;
    while i < args.warmup || started.elapsed() < min_warmup {
        let v = run();
        i += 1;
        println!("{label}: warm-up {i}: {v:.2} {unit}");
    }
    let mut values = Vec::with_capacity(args.runs);
    for i in 0..args.runs {
        let v = run();
        println!("{label}: run {}/{}: {v:.2} {unit}", i + 1, args.runs);
        values.push(v);
    }
    Summary::of(&values)
}

fn main() {
    STARTED.get_or_init(Instant::now);
    let args = Args::parse();
    if args.runs == 0
        || args.protocol.is_empty()
        || args.parallel == 0
        || args.size == 0
        || args.queue.contains(&0)
        || args.crypto_threads.contains(&0)
        || args.server_crypto.contains(&0)
    {
        eprintln!(
            "Error: --runs, --parallel, --size, --queue and --crypto-threads must be positive"
        );
        std::process::exit(2);
    }
    if !(args.warmup_secs >= 0.0 && args.warmup_secs.is_finite()) {
        eprintln!("Error: --warmup-secs must be a non-negative number");
        std::process::exit(2);
    }
    let peers = Arc::new(Peers::new());
    let wants = |t: Test| args.test == Test::All || args.test == t;
    let mut rows = Vec::new();

    // После рукопожатия все наборы используют один уровень записей
    // (AES-256-CTR + HMAC-SHA-512), поэтому при --suite all берётся первый.
    let data_suite = args.suite.list[0];
    let data_label = if args.suite.all {
        "any (same record layer)".to_string()
    } else {
        data_suite.cli_name().to_string()
    };

    let configs = configs(&args);
    for (i, (config, label)) in configs.iter().enumerate() {
        let rig = Rig::new(*config);
        if i == 0 {
            println!("Loopback TCP MSS: {} bytes", scenarios::loopback_mss(&rig));
        }
        println!(
            "Rig: layout={} workers={} per runtime, crypto threads client={} server={}{}",
            config.layout,
            config.threads(),
            config.tuning.crypto_threads,
            config.server_crypto.unwrap_or(config.tuning.crypto_threads),
            if label.is_empty() {
                String::new()
            } else {
                format!(" [{label}]")
            }
        );
        let tag = |name: &str| {
            if label.is_empty() {
                name.to_string()
            } else {
                format!("{name} [{label}]")
            }
        };
        let mut row = |test: String,
                       protocol: Protocol,
                       suite: String,
                       unit: &'static str,
                       summary: Summary| {
            rows.push(Row {
                test,
                config: label.clone(),
                protocol: protocol.label(),
                suite,
                unit,
                summary,
            });
        };

        for &protocol in &args.protocol {
            let p = protocol.label();
            if wants(Test::Handshake) {
                let count = args.count.unwrap_or(1000);
                for &suite in &args.suite.list {
                    let name = tag(&format!("{p} handshake {}", suite.cli_name()));
                    let s = measure(&name, "conn/s", &args, || {
                        scenarios::handshakes(&rig, &peers, protocol, suite, count, args.parallel)
                    });
                    row(
                        format!("handshake x{count}, parallel {}", args.parallel),
                        protocol,
                        suite.cli_name().into(),
                        "conn/s",
                        s,
                    );
                }
            }

            if wants(Test::Stream) {
                let count = args.count.unwrap_or(200_000);
                let s = measure(&tag(&format!("{p} stream")), "msg/s", &args, || {
                    scenarios::stream(
                        &rig,
                        &peers,
                        protocol,
                        data_suite,
                        args.size,
                        count,
                        args.parallel,
                    )
                });
                row(
                    if args.parallel > 1 {
                        format!(
                            "stream {} B x{count}, parallel {}",
                            args.size, args.parallel
                        )
                    } else {
                        format!("stream {} B x{count}", args.size)
                    },
                    protocol,
                    data_label.clone(),
                    "msg/s",
                    s,
                );
            }

            if wants(Test::Pingpong) {
                let count = args.count.unwrap_or(20_000);
                let s = measure(&tag(&format!("{p} pingpong")), "us", &args, || {
                    scenarios::pingpong(&rig, &peers, protocol, data_suite, args.size, count)
                });
                row(
                    format!("ping-pong RTT {} B x{count}", args.size),
                    protocol,
                    data_label.clone(),
                    "us",
                    s,
                );
            }
        }
    }

    // Уровень записей не зависит от стенда: один раз.
    if wants(Test::Record) {
        let count = args.count.unwrap_or(200_000);
        let s = measure("record", "ns/msg", &args, || {
            scenarios::record(args.size, count)
        });
        rows.push(Row {
            test: format!("record seal+open {} B x{count}", args.size),
            config: String::new(),
            protocol: Protocol::Securechat.label(),
            suite: data_label,
            unit: "ns/msg",
            summary: s,
        });
    }

    print_table(&rows);
}
