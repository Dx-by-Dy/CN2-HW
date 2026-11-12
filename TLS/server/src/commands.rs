use std::sync::Arc;

use common::crypto::SuiteId;

use crate::node::Node;

const HELP: &str = "\
Commands:
  /connect <host:port> [x25519|mlkem768|hybrid]  connect to another server
  /list                                           list established sessions
  /use <name>                                     send plain lines to <name>
  /to <name> <text>                               send one message to <name>
  /close <name>                                   close the session with <name>
  /quit                                           close all sessions and exit
  <text>                                          send to the selected peer (or the only one)";

/// Выполнение строки пользователя; `false` — завершить работу.
pub async fn execute(node: &Arc<Node>, line: &str) -> bool {
    let line = line.trim();
    if line.is_empty() {
        return true;
    }
    if !line.starts_with('/') {
        let result = match node.default_target() {
            Ok(name) => node.send(&name, line).await,
            Err(e) => Err(e),
        };
        report(result);
        return true;
    }
    let (cmd, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
    let rest = rest.trim();
    match cmd {
        "/help" => println!("{HELP}"),
        "/quit" | "/exit" => return false,
        "/list" => {
            let peers = node.list();
            if peers.is_empty() {
                println!("[*] No established sessions");
            }
            for info in peers {
                println!("[*] {:?}: {}", info.role, info.summary());
            }
        }
        "/connect" => {
            let mut parts = rest.split_whitespace();
            match (
                parts.next(),
                parts.next().map(str::parse::<SuiteId>),
                parts.next(),
            ) {
                (Some(target), None, None) => node.connect(target.to_owned(), node.default_suite()),
                (Some(target), Some(Ok(suite)), None) => node.connect(target.to_owned(), suite),
                (_, Some(Err(e)), _) => println!("[!] {e}"),
                _ => println!("[!] Usage: /connect <host:port> [x25519|mlkem768|hybrid]"),
            }
        }
        "/use" if !rest.is_empty() => report(node.set_current(rest)),
        "/to" => match rest.split_once(char::is_whitespace) {
            Some((name, text)) => report(node.send(name, text.trim()).await),
            None => println!("[!] Usage: /to <name> <text>"),
        },
        "/close" if !rest.is_empty() => report(node.close(rest).await),
        _ => println!("[!] Unknown command or missing argument, type /help"),
    }
    true
}

fn report(result: Result<(), String>) {
    if let Err(e) = result {
        println!("[!] {e}");
    }
}
