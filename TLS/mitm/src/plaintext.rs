//! Пересылка открытых сообщений в режиме 2 (decrypt), общая для обоих
//! протоколов. M держит две установленные сессии — с клиентом A и с сервером B;
//! сообщения приходят на M расшифрованными, их видно и можно подменить правилом
//! или вручную. Работает поверх [`ChatSession`], поэтому не зависит от того,
//! собственный это протокол или TLS.

use std::sync::Arc;

use common::{Error, Incoming};
use tls::{ChatReceiver, ChatSender, ChatSession};
use tokio::sync::Mutex;

use crate::edit::MessageCommand;
use crate::policy::{Policy, Way};

/// Прокачать открытые сообщения между сессией с A и сессией с B.
pub async fn relay(
    client: ChatSession,
    server: ChatSession,
    policy: Arc<Policy<MessageCommand>>,
) -> Result<(), Error> {
    let ChatSession {
        sender: to_client,
        receiver: from_client,
        ..
    } = client;
    let ChatSession {
        sender: to_server,
        receiver: from_server,
        ..
    } = server;
    // В интерактивном режиме два направления печатают и спрашивают по очереди.
    let gate = Arc::new(Mutex::new(()));

    let c2s = tokio::spawn(pump(
        Way::ClientToServer,
        from_client,
        to_server,
        policy.clone(),
        gate.clone(),
    ));
    let s2c = tokio::spawn(pump(
        Way::ServerToClient,
        from_server,
        to_client,
        policy,
        gate,
    ));
    let _ = tokio::join!(c2s, s2c);
    Ok(())
}

async fn pump(
    way: Way,
    mut from: ChatReceiver,
    to: ChatSender,
    policy: Arc<Policy<MessageCommand>>,
    gate: Arc<Mutex<()>>,
) {
    let mut index = 0usize;
    loop {
        match from.receive().await {
            Ok(Incoming::Message(data)) => {
                index += 1;
                let data = data.to_vec();
                let _g = gate.lock().await;
                show(way, index, &data);
                let command = policy
                    .decide(way, index, &prompt(way, index), |_| Ok(()))
                    .await;
                forward(&to, &data, &command).await;
            }
            Ok(Incoming::Closed) => {
                println!("[decrypt] {} side closed the session", source(way));
                to.close().await.ok();
                return;
            }
            Err(Error::ConnectionClosed) => {
                to.shutdown().await;
                return;
            }
            Err(e) => {
                println!("[decrypt] from {}: {e}", source(way));
                to.abort(&e.to_string()).await;
                return;
            }
        }
    }
}

/// Сторона, от которой пришло сообщение в этом направлении.
fn source(way: Way) -> &'static str {
    match way {
        Way::ClientToServer => "client",
        Way::ServerToClient => "server",
    }
}

fn show(way: Way, index: usize, data: &[u8]) {
    println!(
        "\n[decrypt] #{index} {} ({}): {} bytes plaintext: {:?}",
        way.arrow(),
        way.short(),
        data.len(),
        String::from_utf8_lossy(data)
    );
    print!("{}", crate::dump::hexdump(data, 128));
}

fn prompt(way: Way, index: usize) -> String {
    format!(
        "    [decrypt {} #{index}] action (Enter=forward, ?=help):",
        way.short()
    )
}

async fn forward(sender: &ChatSender, data: &[u8], command: &MessageCommand) {
    let payload = command.apply(data);
    match command.copies {
        0 => println!("    dropped"),
        1 if command.is_pass() => println!("    forwarded"),
        1 => println!(
            "    forwarded (edited): {:?}",
            String::from_utf8_lossy(&payload)
        ),
        n => println!("    forwarded {n} times"),
    }
    for _ in 0..command.copies {
        if let Err(e) = sender.send(payload.clone()).await {
            println!("    send failed: {e}");
            return;
        }
    }
}
