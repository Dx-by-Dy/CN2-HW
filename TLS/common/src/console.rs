//! Консоль: строки stdin идут либо ответом на ожидающий вопрос, либо командой.
//!
//! Нужна потому, что вопросы о доверии задают потоки соединений,
//! а stdin в это время читает основной цикл приложения.

use std::collections::VecDeque;
use std::io::{self, BufRead, Write};
use std::sync::{Arc, Mutex};
use std::thread;

use tokio::sync::{mpsc, oneshot};

use crate::trust::{BoxFuture, TrustPrompt};

#[derive(Default)]
struct State {
    questions: VecDeque<(String, oneshot::Sender<Option<String>>)>,
    eof: bool,
}

/// Консоль. stdin читается отдельным потоком ОС: `tokio::io::stdin` держит
/// блокирующее чтение, из-за которого процесс не может завершиться.
#[derive(Clone)]
pub struct Console {
    state: Arc<Mutex<State>>,
}

impl Console {
    /// Запуск потока чтения stdin; возвращает консоль и канал строк-команд.
    pub fn start() -> (Console, mpsc::UnboundedReceiver<String>) {
        let console = Console {
            state: Arc::default(),
        };
        let (tx, rx) = mpsc::unbounded_channel();
        let reader = console.clone();
        thread::spawn(move || reader.read_loop(tx));
        (console, rx)
    }

    fn read_loop(&self, commands: mpsc::UnboundedSender<String>) {
        for line in io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            let mut state = self.state.lock().unwrap();
            if let Some((_, answer)) = state.questions.pop_front() {
                let _ = answer.send(Some(line));
                if let Some((next, _)) = state.questions.front() {
                    print_question(next);
                }
            } else {
                drop(state);
                if commands.send(line).is_err() {
                    break;
                }
            }
        }
        // stdin закрыт: на все вопросы ответа не будет.
        let mut state = self.state.lock().unwrap();
        state.eof = true;
        for (_, answer) in state.questions.drain(..) {
            let _ = answer.send(None);
        }
    }

    /// Вопрос «да/нет»; ожидание ответа не занимает рабочий поток.
    /// Закрытый stdin означает «нет».
    pub async fn ask(&self, question: String) -> bool {
        self.ask_line(question).await.is_some_and(|a| is_yes(&a))
    }

    /// Вопрос с ответом-строкой; `None`, если stdin закрыт.
    /// Вопросы из разных задач задаются по очереди.
    pub async fn ask_line(&self, question: String) -> Option<String> {
        let (tx, rx) = oneshot::channel();
        {
            let mut state = self.state.lock().unwrap();
            if state.eof {
                println!("{question}\n(stdin is closed, no answer)");
                return None;
            }
            if state.questions.is_empty() {
                print_question(&question);
            }
            state.questions.push_back((question, tx));
        }
        rx.await.ok().flatten()
    }
}

impl TrustPrompt for Console {
    fn confirm(&self, question: String) -> BoxFuture<'_, bool> {
        Box::pin(self.ask(question))
    }
}

fn print_question(question: &str) {
    print!("{question} ");
    let _ = io::stdout().flush();
}

fn is_yes(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Пароль: аргумент, переменная окружения `SECURECHAT_PASSWORD` или ввод с терминала.
pub fn resolve_password(arg: Option<String>, confirm: bool) -> io::Result<String> {
    if let Some(p) = arg.or_else(|| std::env::var("SECURECHAT_PASSWORD").ok()) {
        return Ok(p);
    }
    let password = rpassword::prompt_password("Password: ")?;
    if confirm && rpassword::prompt_password("Repeat password: ")? != password {
        return Err(io::Error::other("passwords do not match"));
    }
    Ok(password)
}

/// Загрузка личности пользователя с сообщениями о ходе работы.
pub fn load_identity(
    name: &str,
    key_path: &std::path::Path,
    password: Option<String>,
) -> Result<crate::Identity, String> {
    let password =
        resolve_password(password, false).map_err(|e| format!("cannot read password: {e}"))?;
    let format = crate::keystore::KeyFormat::detect(key_path).map_err(|e| e.to_string())?;
    println!(
        "[*] Loading private key {} (format: {format}) ...",
        key_path.display()
    );
    let identity = format
        .store()
        .load(name, key_path, &password)
        .map_err(|e| e.to_string())?;
    println!(
        "[*] Identity '{}', key fingerprint {}",
        identity.name(),
        identity.fingerprint()
    );
    Ok(identity)
}

/// Файл известных пользователей по умолчанию: `<файл ключа>.known`.
pub fn default_known_peers(key_path: &std::path::Path) -> std::path::PathBuf {
    let mut s = key_path.as_os_str().to_owned();
    s.push(".known");
    s.into()
}
