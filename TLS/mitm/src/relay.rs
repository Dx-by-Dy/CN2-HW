//! Режим 1: ретранслятор. Кадры идут как есть; оператор по каждому решает
//! переслать, выбросить, повторить или поменять байты. По словам протокола:
//! порча ClientHello, ServerHello или одного из Auth-кадров ломает рукопожатие
//! (подпись покрывает H), порча байта шифртекста записи ломает HMAC.

use std::sync::Arc;

use common::Error;
use common::frame::read_raw_frame;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::Mutex;

use crate::dump::{Parsed, fields_table, hexdump, parse, parse_tls};
use crate::edit::FrameCommand;
use crate::policy::{Policy, Way};

/// Что пересылается: кадры собственного протокола или записи TLS.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Wire {
    SecureChat,
    Tls,
}

impl Wire {
    /// Прочитать с провода одну единицу разбора (кадр или запись TLS).
    async fn read(self, r: &mut OwnedReadHalf) -> Result<Vec<u8>, Error> {
        match self {
            Self::SecureChat => read_raw_frame(r).await,
            Self::Tls => read_tls_record(r).await,
        }
    }

    /// Разобрать её на поля со смещениями для дампа и правок.
    fn parse(self, bytes: &[u8]) -> Parsed {
        match self {
            Self::SecureChat => parse(bytes),
            Self::Tls => parse_tls(bytes),
        }
    }
}

/// Длина заголовка записи TLS: тип (1) + версия (2) + длина (2).
const TLS_HEADER_LEN: usize = 5;

/// Прочитать одну запись TLS: 5-байтовый заголовок, затем фрагмент.
/// Конец потока до начала записи — штатное завершение.
async fn read_tls_record(r: &mut OwnedReadHalf) -> Result<Vec<u8>, Error> {
    let mut record = vec![0u8; TLS_HEADER_LEN];
    match r.read(&mut record[..1]).await? {
        0 => return Err(Error::ConnectionClosed),
        _ => r.read_exact(&mut record[1..]).await?,
    };
    let len = u16::from_be_bytes([record[3], record[4]]) as usize;
    record.resize(TLS_HEADER_LEN + len, 0);
    r.read_exact(&mut record[TLS_HEADER_LEN..]).await?;
    Ok(record)
}

/// Параметры одного сеанса ретрансляции.
pub struct RelayConfig {
    pub server_addr: String,
    pub dump_limit: usize,
    pub wire: Wire,
    pub policy: Arc<Policy<FrameCommand>>,
}

/// Принять соединение от A, открыть соединение до B и прокачать трафик.
pub async fn run_session(client: TcpStream, config: Arc<RelayConfig>) -> Result<(), Error> {
    let client_addr = client
        .peer_addr()
        .map_or_else(|_| "?".into(), |a| a.to_string());
    println!(
        "[relay] {} connected, dialing {}",
        client_addr, config.server_addr
    );
    let server = TcpStream::connect(&config.server_addr)
        .await
        .map_err(|e| Error::Other(format!("cannot connect to {}: {e}", config.server_addr)))?;
    client.set_nodelay(true)?;
    server.set_nodelay(true)?;

    let (cr, cw) = client.into_split();
    let (sr, sw) = server.into_split();
    // В интерактивном режиме два направления пишутся по очереди, чтобы
    // вопросы оператору не перемешивались.
    let gate = Arc::new(Mutex::new(()));

    let c2s = tokio::spawn(pump(
        cr,
        sw,
        Way::ClientToServer,
        config.clone(),
        gate.clone(),
    ));
    let s2c = tokio::spawn(pump(sr, cw, Way::ServerToClient, config, gate));
    let (a, b) = tokio::join!(c2s, s2c);
    for r in [a, b] {
        match r {
            Ok(Ok(())) | Ok(Err(Error::ConnectionClosed)) => {}
            Ok(Err(e)) => println!("[relay] {client_addr}: {e}"),
            Err(e) => println!("[relay] {client_addr}: task panicked: {e}"),
        }
    }
    println!("[relay] {client_addr} session ended");
    Ok(())
}

async fn pump(
    mut r: OwnedReadHalf,
    mut w: OwnedWriteHalf,
    way: Way,
    config: Arc<RelayConfig>,
    gate: Arc<Mutex<()>>,
) -> Result<(), Error> {
    let mut index = 0usize;
    loop {
        let frame = match config.wire.read(&mut r).await {
            Ok(f) => f,
            Err(Error::ConnectionClosed) => {
                // Передача закрыта с одной стороны: закрываем и вторую.
                let _ = w.shutdown().await;
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        index += 1;

        // Весь блок «напечатать + спросить + записать» держит замок, чтобы
        // вывод одного направления не перемешался с вопросом другого.
        let _guard = gate.lock().await;
        let parsed = config.wire.parse(&frame);
        println!(
            "\n[relay] #{index} {} ({}): {}",
            way.arrow(),
            way.short(),
            parsed.title
        );
        print!("{}", fields_table(&parsed));
        print!("{}", hexdump(&frame, config.dump_limit));

        let prompt = format!(
            "    [relay {} #{index}] action (Enter=forward, ?=help):",
            way.short()
        );
        let command = config
            .policy
            .decide(way, index, &prompt, |c| validate(c, &parsed, &frame))
            .await;
        apply_and_send(&mut w, frame, &parsed, &command).await?;
    }
}

fn validate(command: &FrameCommand, parsed: &Parsed, frame: &[u8]) -> Result<(), String> {
    // Пробный прогон: ловим вылет за кадр или ссылки на поля, которых нет.
    command.apply(&mut frame.to_vec(), parsed).map(|_| ())
}

async fn apply_and_send(
    w: &mut (impl AsyncWrite + Unpin),
    mut frame: Vec<u8>,
    parsed: &Parsed,
    command: &FrameCommand,
) -> Result<(), Error> {
    if !command.edits.is_empty() {
        let changes = command
            .apply(&mut frame, parsed)
            .map_err(|e| Error::Other(format!("edit failed: {e}")))?;
        for c in changes {
            println!("    edited: {c}");
        }
    }
    match command.copies {
        0 => println!("    dropped"),
        1 if command.is_pass() => println!("    forwarded"),
        1 => println!("    forwarded (edited)"),
        n => println!("    forwarded {n} times"),
    }
    for _ in 0..command.copies {
        w.write_all(&frame).await?;
    }
    Ok(())
}
