//! Кто решает судьбу перехваченного сообщения: правило из командной строки,
//! оператор в консоли или (в автоматическом режиме) никто — сообщение пересылается.

use std::fmt;
use std::str::FromStr;

use common::console::Console;

/// Направление передачи через посредника.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    ClientToServer,
    ServerToClient,
}

impl Way {
    pub fn short(self) -> &'static str {
        match self {
            Self::ClientToServer => "c2s",
            Self::ServerToClient => "s2c",
        }
    }

    pub fn arrow(self) -> &'static str {
        match self {
            Self::ClientToServer => "client -> server",
            Self::ServerToClient => "server -> client",
        }
    }
}

impl fmt::Display for Way {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.short())
    }
}

impl FromStr for Way {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "c2s" => Ok(Self::ClientToServer),
            "s2c" => Ok(Self::ServerToClient),
            _ => Err(format!("unknown direction '{s}' (expected c2s or s2c)")),
        }
    }
}

/// Команда оператора: что сделать с сообщением.
pub trait Command: FromStr<Err = String> + Clone + Send + Sync + 'static {
    /// Переслать без изменений.
    fn pass() -> Self;
    /// Справка по командам.
    const HELP: &'static str;
}

/// Правило «в направлении `way` с сообщением номер `index` (с 1) сделать `command`».
#[derive(Clone, Debug)]
pub struct Rule<C> {
    pub way: Way,
    pub index: usize,
    pub command: C,
}

/// Формат `WAY:N:COMMAND`, например `c2s:3:flip ct`.
impl<C: Command> FromStr for Rule<C> {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let mut parts = s.splitn(3, ':');
        let (Some(way), Some(index), Some(command)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(format!(
                "rule '{s}' must look like WAY:N:COMMAND, e.g. c2s:3:flip ct"
            ));
        };
        let index = index
            .parse()
            .ok()
            .filter(|&i| i > 0)
            .ok_or_else(|| format!("rule '{s}': message number must be a positive integer"))?;
        Ok(Self {
            way: way.parse()?,
            index,
            command: command.parse().map_err(|e| format!("rule '{s}': {e}"))?,
        })
    }
}

pub struct Policy<C> {
    rules: Vec<Rule<C>>,
    console: Option<Console>,
}

impl<C: Command> Policy<C> {
    /// Без вопросов: правила, остальное пересылается.
    pub fn auto(rules: Vec<Rule<C>>) -> Self {
        Self {
            rules,
            console: None,
        }
    }

    /// Правила, а для остальных сообщений — вопрос оператору.
    pub fn interactive(rules: Vec<Rule<C>>, console: Console) -> Self {
        Self {
            rules,
            console: Some(console),
        }
    }

    pub fn is_interactive(&self) -> bool {
        self.console.is_some()
    }

    /// Решение по сообщению. `check` отбраковывает неприменимую команду
    /// (например, смещение за концом кадра), и вопрос задаётся снова.
    pub async fn decide(
        &self,
        way: Way,
        index: usize,
        prompt: &str,
        check: impl Fn(&C) -> Result<(), String>,
    ) -> C {
        if let Some(rule) = self.rules.iter().find(|r| r.way == way && r.index == index) {
            println!("    rule {way}:{index} applies");
            return rule.command.clone();
        }
        let Some(console) = &self.console else {
            return C::pass();
        };
        loop {
            // Закрытый stdin: дальше без вопросов.
            let Some(line) = console.ask_line(prompt.to_owned()).await else {
                return C::pass();
            };
            if matches!(line.trim(), "?" | "h" | "help") {
                println!("{}", C::HELP);
                continue;
            }
            match line.parse::<C>().and_then(|c| check(&c).map(|()| c)) {
                Ok(command) => return command,
                Err(e) => println!("    {e} (type 'help' for the list of commands)"),
            }
        }
    }
}
