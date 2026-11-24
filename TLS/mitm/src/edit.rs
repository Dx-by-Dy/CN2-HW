//! Команды режима 1: правка байтов кадра перед пересылкой, удаление, повтор.
//!
//! Место правки — смещение от начала кадра (`20`, `0x14`) или поле из таблицы
//! дампа со сдвигом (`ct`, `ct+3`, `mac`, `name`, `seq+7`).

use std::str::FromStr;

use crate::dump;
use crate::policy::Command;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum At {
    Offset(usize),
    Field { key: String, plus: usize },
}

impl At {
    fn resolve(&self, parsed: &dump::Parsed) -> Result<usize, String> {
        match self {
            Self::Offset(o) => Ok(*o),
            Self::Field { key, plus } => {
                let field = parsed
                    .field(key)
                    .ok_or_else(|| format!("this frame has no field '{key}'"))?;
                Ok(field.start + plus)
            }
        }
    }
}

impl FromStr for At {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        if let Some(h) = s.strip_prefix("0x") {
            return usize::from_str_radix(h, 16)
                .map(Self::Offset)
                .map_err(|_| format!("bad offset '{s}'"));
        }
        if let Ok(o) = s.parse() {
            return Ok(Self::Offset(o));
        }
        let (key, plus) = match s.split_once('+') {
            Some((k, p)) => (k, p.parse().map_err(|_| format!("bad offset '{s}'"))?),
            None => (s, 0),
        };
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_lowercase()) {
            return Err(format!("bad offset '{s}'"));
        }
        Ok(Self::Field {
            key: key.to_owned(),
            plus,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Edit {
    /// XOR байтов: в CTR это ровно те же биты открытого текста.
    Xor { at: At, bytes: Vec<u8> },
    /// Замена байтов.
    Set { at: At, bytes: Vec<u8> },
}

/// Что сделать с кадром: правки и сколько раз отправить (0 — выбросить).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameCommand {
    pub edits: Vec<Edit>,
    pub copies: usize,
}

impl FrameCommand {
    /// Применить правки к кадру, разобранному как `parsed` (им резолвятся
    /// имена полей вроде `ct`); возвращает описание изменённых байтов.
    pub fn apply(&self, frame: &mut [u8], parsed: &dump::Parsed) -> Result<Vec<String>, String> {
        let mut changes = Vec::new();
        for edit in &self.edits {
            let (at, bytes, xor) = match edit {
                Edit::Xor { at, bytes } => (at, bytes, true),
                Edit::Set { at, bytes } => (at, bytes, false),
            };
            let start = at.resolve(parsed)?;
            let end = start + bytes.len();
            if end > frame.len() {
                return Err(format!(
                    "bytes {start}..{end} are outside the frame of {} bytes",
                    frame.len()
                ));
            }
            let before = hex::encode(&frame[start..end]);
            for (b, v) in frame[start..end].iter_mut().zip(bytes) {
                *b = if xor { *b ^ v } else { *v };
            }
            changes.push(format!(
                "offset {start}: {before} -> {}",
                hex::encode(&frame[start..end])
            ));
        }
        Ok(changes)
    }

    pub fn is_pass(&self) -> bool {
        self.edits.is_empty() && self.copies == 1
    }
}

impl Command for FrameCommand {
    fn pass() -> Self {
        Self {
            edits: Vec::new(),
            copies: 1,
        }
    }

    const HELP: &'static str = "\
    Commands (several can be joined with ';', e.g. 'flip ct; dup'):
      Enter, f       forward the frame unchanged
      d              drop the frame
      dup            forward the frame twice (replay)
      flip AT        invert the lowest bit of the byte at AT
      xor AT HEX     XOR bytes starting at AT with HEX (e.g. xor ct 1a)
      set AT HEX     overwrite bytes starting at AT with HEX
      text AT STR    overwrite bytes starting at AT with ASCII STR
    AT is an offset from the frame start (20, 0x14) or a field key from the
    table in square brackets with an optional shift (ct, ct+3, mac, name, seq+7).";
}

impl FromStr for FrameCommand {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let mut cmd = Self::pass();
        for part in s.split(';').map(str::trim) {
            let (op, rest) = part.split_once(' ').unwrap_or((part, ""));
            let rest = rest.trim();
            let mut args = rest.split_whitespace();
            let mut at = || -> Result<At, String> {
                args.next()
                    .ok_or_else(|| format!("'{op}' needs a place: offset or field"))?
                    .parse()
            };
            match op {
                "" | "f" | "forward" => {}
                "d" | "drop" => cmd.copies = 0,
                "dup" => cmd.copies = 2,
                "flip" => {
                    let at = at()?;
                    cmd.edits.push(Edit::Xor { at, bytes: vec![1] });
                }
                "xor" | "set" => {
                    let at = at()?;
                    let hex_arg = args
                        .next()
                        .ok_or_else(|| format!("'{op}' needs hex bytes"))?;
                    let bytes = hex::decode(hex_arg)
                        .ok()
                        .filter(|b| !b.is_empty())
                        .ok_or_else(|| format!("'{hex_arg}' is not hex bytes"))?;
                    cmd.edits.push(if op == "xor" {
                        Edit::Xor { at, bytes }
                    } else {
                        Edit::Set { at, bytes }
                    });
                }
                "text" => {
                    let (place, text) = rest
                        .split_once(' ')
                        .ok_or_else(|| "'text' needs a place and a string".to_string())?;
                    cmd.edits.push(Edit::Set {
                        at: place.parse()?,
                        bytes: text.as_bytes().to_vec(),
                    });
                }
                other => return Err(format!("unknown command '{other}'")),
            }
        }
        Ok(cmd)
    }
}

/// Команды режима 2: что сделать с уже расшифрованным сообщением.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageEdit {
    /// Заменить всё сообщение на эти байты.
    Replace(Vec<u8>),
    /// Дописать байты в конец.
    Append(Vec<u8>),
    /// XOR, начиная со смещения в сообщении.
    Xor { at: usize, bytes: Vec<u8> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageCommand {
    pub edit: Option<MessageEdit>,
    pub copies: usize,
}

impl MessageCommand {
    pub fn apply(&self, data: &[u8]) -> Vec<u8> {
        let mut out = data.to_vec();
        match &self.edit {
            None => {}
            Some(MessageEdit::Replace(b)) => out = b.clone(),
            Some(MessageEdit::Append(b)) => out.extend_from_slice(b),
            Some(MessageEdit::Xor { at, bytes }) => {
                for (i, b) in bytes.iter().enumerate() {
                    if let Some(x) = out.get_mut(at + i) {
                        *x ^= b;
                    }
                }
            }
        }
        out
    }

    pub fn is_pass(&self) -> bool {
        self.edit.is_none() && self.copies == 1
    }
}

impl Command for MessageCommand {
    fn pass() -> Self {
        Self {
            edit: None,
            copies: 1,
        }
    }

    const HELP: &'static str = "\
    Commands:
      Enter, f           forward the plaintext unchanged
      d                  drop the message
      dup                forward the message twice
      text STR           replace the plaintext with STR
      append STR         append STR to the plaintext
      xor N HEX          XOR bytes starting at byte N with HEX";
}

impl FromStr for MessageCommand {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if matches!(s, "" | "f" | "forward") {
            return Ok(Self::pass());
        }
        if matches!(s, "d" | "drop") {
            return Ok(Self {
                edit: None,
                copies: 0,
            });
        }
        if s == "dup" {
            return Ok(Self {
                edit: None,
                copies: 2,
            });
        }
        if let Some(rest) = s.strip_prefix("text ") {
            return Ok(Self {
                edit: Some(MessageEdit::Replace(rest.as_bytes().to_vec())),
                copies: 1,
            });
        }
        if let Some(rest) = s.strip_prefix("append ") {
            return Ok(Self {
                edit: Some(MessageEdit::Append(rest.as_bytes().to_vec())),
                copies: 1,
            });
        }
        if let Some(rest) = s.strip_prefix("xor ") {
            let mut parts = rest.split_whitespace();
            let at: usize = parts
                .next()
                .ok_or("'xor' needs an offset")?
                .parse()
                .map_err(|_| "'xor' offset must be a number".to_string())?;
            let hex_arg = parts.next().ok_or("'xor' needs hex bytes")?;
            let bytes = hex::decode(hex_arg).map_err(|_| format!("'{hex_arg}' is not hex"))?;
            return Ok(Self {
                edit: Some(MessageEdit::Xor { at, bytes }),
                copies: 1,
            });
        }
        Err(format!("unknown command '{s}'"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_applies_edits() {
        let cmd: FrameCommand = "flip 1; xor 0x02 ff; set 3 aabb; dup".parse().unwrap();
        assert_eq!(cmd.copies, 2);
        let mut frame = vec![0u8; 6];
        let parsed = dump::parse(&frame);
        let changes = cmd.apply(&mut frame, &parsed).unwrap();
        assert_eq!(frame, [0, 1, 0xff, 0xaa, 0xbb, 0]);
        assert_eq!(changes.len(), 3);
        assert!(cmd.apply(&mut [0u8; 2], &dump::parse(&[0u8; 2])).is_err());
    }

    #[test]
    fn field_offsets_resolve_in_records() {
        // Запись: тип кадра, длина, тип записи, seq, 3 байта шифртекста, MAC.
        let mut frame = vec![0x10, 0, 0, 0, 76, 2];
        frame.extend_from_slice(&5u64.to_be_bytes());
        frame.extend_from_slice(b"abc");
        frame.extend_from_slice(&[0u8; 64]);
        let cmd: FrameCommand = "set ct+1 58; flip seq+7".parse().unwrap();
        let parsed = dump::parse(&frame);
        cmd.apply(&mut frame, &parsed).unwrap();
        assert_eq!(&frame[14..17], b"aXc");
        assert_eq!(frame[13], 4);
        assert!(
            "flip name"
                .parse::<FrameCommand>()
                .unwrap()
                .apply(&mut frame, &parsed)
                .is_err()
        );
        assert_eq!("".parse::<FrameCommand>().unwrap(), FrameCommand::pass());
        assert_eq!("d".parse::<FrameCommand>().unwrap().copies, 0);
    }
}
