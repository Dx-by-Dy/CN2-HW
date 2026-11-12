//! Замеры производительности защищённого чата (задание 3).
//!
//! Сервер и клиент работают в одном процессе и общаются через loopback;
//! процесс не перезапускается между соединениями и прогонами.

mod scenarios;
mod setup;
mod stats;

use std::sync::Arc;

use clap::{Parser, ValueEnum};
use common::crypto::SuiteId;

use setup::Peers;
use stats::{Row, Summary, print_table};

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
    /// Cipher suite: x25519, mlkem768, hybrid or all
    #[arg(long, default_value = "all", value_parser = parse_suites)]
    suite: Suites,
    /// Measured runs per test
    #[arg(long, default_value_t = 5)]
    runs: usize,
    /// Warm-up runs before measuring (not counted)
    #[arg(long, default_value_t = 1)]
    warmup: usize,
    /// Connections / messages / rounds per run (default depends on the test)
    #[arg(long)]
    count: Option<usize>,
    /// Message size in bytes
    #[arg(long, default_value_t = 1024)]
    size: usize,
    /// Concurrent clients in the handshake test
    #[arg(long, default_value_t = 1)]
    parallel: usize,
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

/// Выполнить `warmup + runs` прогонов, печатая каждый, и вернуть сводку по измеренным.
async fn measure<F, Fut>(label: &str, unit: &str, args: &Args, mut run: F) -> Summary
where
    F: FnMut() -> Fut,
    Fut: Future<Output = f64>,
{
    for i in 0..args.warmup {
        let v = run().await;
        println!("{label}: warm-up {}/{}: {v:.2} {unit}", i + 1, args.warmup);
    }
    let mut values = Vec::with_capacity(args.runs);
    for i in 0..args.runs {
        let v = run().await;
        println!("{label}: run {}/{}: {v:.2} {unit}", i + 1, args.runs);
        values.push(v);
    }
    Summary::of(&values)
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    if args.runs == 0 || args.parallel == 0 || args.size == 0 {
        eprintln!("Error: --runs, --parallel and --size must be positive");
        std::process::exit(2);
    }
    let peers = Arc::new(Peers::new());
    let wants = |t: Test| args.test == Test::All || args.test == t;
    let mut rows = Vec::new();

    if wants(Test::Handshake) {
        let count = args.count.unwrap_or(1000);
        for &suite in &args.suite.list {
            let label = format!("handshake {}", suite.cli_name());
            let s = measure(&label, "conn/s", &args, || {
                scenarios::handshakes(peers.clone(), suite, count, args.parallel)
            })
            .await;
            rows.push(Row {
                test: format!("handshake x{count}, parallel {}", args.parallel),
                suite: suite.cli_name().into(),
                unit: "conn/s",
                summary: s,
            });
        }
    }

    // После рукопожатия все наборы используют один уровень записей
    // (AES-256-CTR + HMAC-SHA-512), поэтому при --suite all берётся первый.
    let data_suite = args.suite.list[0];
    let data_label = if args.suite.all {
        "any (same record layer)".to_string()
    } else {
        data_suite.cli_name().to_string()
    };

    if wants(Test::Stream) {
        let count = args.count.unwrap_or(200_000);
        let s = measure("stream", "msg/s", &args, || {
            scenarios::stream(&peers, data_suite, args.size, count)
        })
        .await;
        rows.push(Row {
            test: format!("stream {} B x{count}", args.size),
            suite: data_label.clone(),
            unit: "msg/s",
            summary: s,
        });
    }

    if wants(Test::Pingpong) {
        let count = args.count.unwrap_or(20_000);
        let s = measure("pingpong", "us", &args, || {
            scenarios::pingpong(&peers, data_suite, args.size, count)
        })
        .await;
        rows.push(Row {
            test: format!("ping-pong RTT {} B x{count}", args.size),
            suite: data_label.clone(),
            unit: "us",
            summary: s,
        });
    }

    if wants(Test::Record) {
        let count = args.count.unwrap_or(200_000);
        let s = measure("record", "ns/msg", &args, || async {
            scenarios::record(args.size, count)
        })
        .await;
        rows.push(Row {
            test: format!("record seal+open {} B x{count}", args.size),
            suite: data_label,
            unit: "ns/msg",
            summary: s,
        });
    }

    print_table(&rows);
}
