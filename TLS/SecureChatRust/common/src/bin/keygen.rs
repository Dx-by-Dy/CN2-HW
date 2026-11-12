//! Генерация пары ключей Ed25519 пользователя.

use std::path::PathBuf;
use std::process::ExitCode;

use common::Identity;
use common::console::resolve_password;

const USAGE: &str = "Usage: keygen <user_name> <private_key_file> [--password <password>]\n\
    Creates <private_key_file> (encrypted with the password) and <private_key_file>.pub.\n\
    Without --password the password is taken from SECURECHAT_PASSWORD or asked interactively.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (name, path, password) = match args.as_slice() {
        [name, path] => (name, path, None),
        [name, path, flag, pw] if flag == "--password" => (name, path, Some(pw.clone())),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    match run(name, PathBuf::from(path), password) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(
    name: &str,
    path: PathBuf,
    password: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let password = resolve_password(password, true)?;
    if password.is_empty() {
        return Err("password must not be empty".into());
    }
    let identity: Identity = Identity::generate(name)?;
    identity.save(&path, &password)?;
    println!("Generated Ed25519 key pair for '{name}'");
    println!(
        "  private key: {} (encrypted with password)",
        path.display()
    );
    println!(
        "  public key:  {}",
        Identity::<common::crypto::Ed25519>::public_key_path(&path).display()
    );
    println!("  fingerprint: {}", identity.fingerprint());
    Ok(())
}
