//! Разбор кадра на поля со смещениями и шестнадцатеричный дамп.
//!
//! Смещения считаются от начала кадра (байт типа кадра = 0), так же как
//! их показывает диссектор Wireshark (`wireshark/securechat.lua`).

use common::crypto::SuiteId;
use common::frame::{FRAME_HEADER_LEN, FrameKind};
use common::record::{ContentType, RECORD_HEADER_LEN};
use common::trust::fingerprint;

/// Длина имитовставки HMAC-SHA-512.
pub const MAC_LEN: usize = 64;

/// Поле кадра.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// Короткое имя для команд правки (`flip ct+3`).
    pub key: &'static str,
    pub label: &'static str,
    pub start: usize,
    pub len: usize,
    pub value: String,
}

/// Разобранный кадр: краткое описание и поля.
#[derive(Clone, Debug)]
pub struct Parsed {
    pub title: String,
    pub fields: Vec<Field>,
}

impl Parsed {
    pub fn field(&self, key: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.key == key)
    }
}

/// Разбор кадра. Неполный или испорченный кадр разбирается насколько возможно.
pub fn parse(frame: &[u8]) -> Parsed {
    let mut fields = Vec::new();
    let mut push = |key, label, start: usize, len: usize, value: String| {
        fields.push(Field {
            key,
            label,
            start,
            len,
            value,
        })
    };
    if frame.len() < FRAME_HEADER_LEN {
        return Parsed {
            title: format!("truncated frame, {} bytes", frame.len()),
            fields,
        };
    }
    let kind = FrameKind::from_u8(frame[0]);
    let kind_name = kind.map_or("unknown", FrameKind::name);
    push(
        "type",
        "frame type",
        0,
        1,
        format!("0x{:02x} {kind_name}", frame[0]),
    );
    let len = u32::from_be_bytes(frame[1..5].try_into().unwrap());
    push("len", "payload length", 1, 4, len.to_string());
    let payload = &frame[FRAME_HEADER_LEN..];

    let title = match kind {
        Some(k @ (FrameKind::ClientHello | FrameKind::ServerHello)) => {
            let name = parse_hello(payload, &mut push);
            format!("{} from '{}'", k.name(), name.unwrap_or_else(|| "?".into()))
        }
        Some(FrameKind::Record) => parse_record(payload, &mut push),
        Some(FrameKind::Alert) => {
            let text = String::from_utf8_lossy(payload).into_owned();
            push(
                "text",
                "reason (plain text)",
                5,
                payload.len(),
                format!("{text:?}"),
            );
            format!("Alert {text:?}")
        }
        None => format!("unknown frame type 0x{:02x}", frame[0]),
    };
    Parsed {
        title: format!("{title}, {} bytes", frame.len()),
        fields,
    }
}

type Push<'a> = dyn FnMut(&'static str, &'static str, usize, usize, String) + 'a;

/// Поля Hello; возвращает имя пользователя.
fn parse_hello(p: &[u8], push: &mut Push<'_>) -> Option<String> {
    let base = FRAME_HEADER_LEN;
    let version = *p.first()?;
    push("version", "protocol version", base, 1, version.to_string());
    let suite = *p.get(1)?;
    let suite_name = SuiteId::from_u8(suite).map_or("unknown", SuiteId::cli_name);
    push(
        "suite",
        "cipher suite",
        base + 1,
        1,
        format!("{suite} ({suite_name})"),
    );

    let mut pos = 2;
    let mut field16 = |key, label, render: &dyn Fn(&[u8]) -> String| -> Option<Vec<u8>> {
        let n = u16::from_be_bytes(p.get(pos..pos + 2)?.try_into().unwrap()) as usize;
        push("", "  length", base + pos, 2, n.to_string());
        let v = p.get(pos + 2..pos + 2 + n)?;
        push(key, label, base + pos + 2, n, render(v));
        pos += 2 + n;
        Some(v.to_vec())
    };
    let name = field16("name", "user name", &|v| {
        format!("{:?}", String::from_utf8_lossy(v))
    })?;
    field16("key", "Ed25519 public key", &|v| fingerprint(v))?;
    field16("kex", "key exchange share", &|v| short_hex(v))?;
    Some(String::from_utf8_lossy(&name).into_owned())
}

/// Поля записи; возвращает заголовок.
fn parse_record(p: &[u8], push: &mut Push<'_>) -> String {
    let base = FRAME_HEADER_LEN;
    if p.len() < RECORD_HEADER_LEN + MAC_LEN {
        return "Record (too short)".into();
    }
    let content = ContentType::from_u8(p[0]);
    let content_name = content.map_or("unknown".into(), |c| format!("{c:?}"));
    push(
        "rtype",
        "record type (clear)",
        base,
        1,
        format!("{} {content_name}", p[0]),
    );
    let seq = u64::from_be_bytes(p[1..9].try_into().unwrap());
    push(
        "seq",
        "sequence number (clear)",
        base + 1,
        8,
        seq.to_string(),
    );
    let ct_len = p.len() - RECORD_HEADER_LEN - MAC_LEN;
    push(
        "ct",
        "ciphertext (AES-256-CTR)",
        base + RECORD_HEADER_LEN,
        ct_len,
        short_hex(&p[RECORD_HEADER_LEN..RECORD_HEADER_LEN + ct_len]),
    );
    push(
        "mac",
        "HMAC-SHA-512 tag",
        base + RECORD_HEADER_LEN + ct_len,
        MAC_LEN,
        short_hex(&p[p.len() - MAC_LEN..]),
    );
    format!("Record {content_name} seq {seq}")
}

/// Длина заголовка записи TLS: тип (1) + версия (2) + длина (2).
const TLS_HEADER_LEN: usize = 5;

/// Имя типа содержимого записи TLS (RFC 8446).
fn tls_content_name(t: u8) -> &'static str {
    match t {
        20 => "ChangeCipherSpec",
        21 => "Alert",
        22 => "Handshake",
        23 => "ApplicationData",
        _ => "unknown",
    }
}

/// Разбор записи TLS на поля со смещениями от начала записи. Тело после
/// ServerHello зашифровано (тип ApplicationData), поэтому полезен в основном
/// заголовок: тип, версия, длина. Поле `body` — фрагмент записи целиком.
pub fn parse_tls(record: &[u8]) -> Parsed {
    let mut fields = Vec::new();
    let mut push = |key, label, start: usize, len: usize, value: String| {
        fields.push(Field {
            key,
            label,
            start,
            len,
            value,
        })
    };
    if record.len() < TLS_HEADER_LEN {
        return Parsed {
            title: format!("truncated TLS record, {} bytes", record.len()),
            fields,
        };
    }
    let content = record[0];
    let content_name = tls_content_name(content);
    push(
        "type",
        "content type",
        0,
        1,
        format!("0x{content:02x} {content_name}"),
    );
    let version = u16::from_be_bytes(record[1..3].try_into().unwrap());
    push(
        "ver",
        "legacy record version",
        1,
        2,
        format!("0x{version:04x}"),
    );
    let len = u16::from_be_bytes(record[3..5].try_into().unwrap()) as usize;
    push("len", "fragment length", 3, 2, len.to_string());
    let body = &record[TLS_HEADER_LEN..];
    push(
        "body",
        match content {
            22 => "handshake message",
            23 => "fragment (ciphertext)",
            20 => "change_cipher_spec (compat)",
            21 => "alert (level, code)",
            _ => "fragment",
        },
        TLS_HEADER_LEN,
        body.len(),
        short_hex(body),
    );

    // Открытые рукопожатия на проводе в TLS 1.3 — это только ClientHello и
    // ServerHello; остальные идут внутри ApplicationData в зашифрованном виде.
    let detail = match (content, body.first()) {
        (22, Some(1)) => " ClientHello".to_string(),
        (22, Some(2)) => " ServerHello".to_string(),
        (22, Some(h)) => format!(" handshake type {h}"),
        _ => String::new(),
    };
    Parsed {
        title: format!(
            "TLS {content_name}{detail}, {} bytes ({len}-byte fragment)",
            record.len()
        ),
        fields,
    }
}

/// Начало байтовой строки в hex и длина.
pub fn short_hex(v: &[u8]) -> String {
    const SHOWN: usize = 12;
    if v.len() <= SHOWN {
        hex::encode(v)
    } else {
        format!("{}... ({} bytes)", hex::encode(&v[..SHOWN]), v.len())
    }
}

/// Таблица полей.
pub fn fields_table(parsed: &Parsed) -> String {
    let mut out = String::from("    offset  len   field                     value\n");
    for f in &parsed.fields {
        let key = if f.key.is_empty() {
            String::new()
        } else {
            format!("[{}]", f.key)
        };
        out += &format!(
            "    {:>6}  {:<5} {:<25} {} {}\n",
            f.start, f.len, f.label, f.value, key
        );
    }
    out
}

/// Классический дамп: смещение, 16 байт в hex, те же байты как ASCII.
/// `limit` — сколько байт показать (0 — все).
pub fn hexdump(bytes: &[u8], limit: usize) -> String {
    let shown = if limit == 0 {
        bytes.len()
    } else {
        bytes.len().min(limit)
    };
    let mut out = String::new();
    for (row, chunk) in bytes[..shown].chunks(16).enumerate() {
        let mut hex = String::new();
        for (i, b) in chunk.iter().enumerate() {
            if i == 8 {
                hex.push(' ');
            }
            hex += &format!("{b:02x} ");
        }
        let ascii: String = chunk
            .iter()
            .map(|&b| {
                if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        out += &format!("    {:04x}  {hex:<49} |{ascii}|\n", row * 16);
    }
    if shown < bytes.len() {
        out += &format!(
            "    ... {} more bytes (use --dump-limit 0 for the whole frame)\n",
            bytes.len() - shown
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::hello::Hello;

    #[test]
    fn hello_fields_point_at_their_bytes() {
        let hello = Hello {
            version: 1,
            suite: 1,
            name: "alice".into(),
            identity_key: vec![7; 32],
            kex_share: vec![9; 32],
        };
        let mut frame = vec![FrameKind::ClientHello as u8];
        let payload = hello.encode();
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&payload);

        let parsed = parse(&frame);
        assert!(parsed.title.starts_with("ClientHello from 'alice'"));
        let name = parsed.field("name").unwrap();
        assert_eq!(&frame[name.start..name.start + name.len], b"alice");
        let kex = parsed.field("kex").unwrap();
        assert_eq!(kex.start + kex.len, frame.len());
    }

    #[test]
    fn hexdump_limits_output() {
        let dump = hexdump(&[0x41; 40], 16);
        assert!(dump.contains("|AAAAAAAAAAAAAAAA|"));
        assert!(dump.contains("24 more bytes"));
    }
}
