//! Генерация пары ключей Ed25519 пользователя.

use std::path::PathBuf;
use std::process::ExitCode;

use common::Identity;
use common::console::resolve_password;
use common::keystore::KeyFormat;

const USAGE: &str = "Usage: keygen <user_name> <private_key_file> [--format securechat|pem] [--password <password>]\n\
    Creates <private_key_file> (encrypted with the password) and its public part:\n\
      securechat (default)  own format, public key in <private_key_file>.pub\n\
      pem                   PKCS#8 PEM (scrypt + AES-256-CBC) and a self-signed\n\
                            X.509 certificate <private_key_file>.crt (readable by openssl)\n\
    Without --password the password is taken from SECURECHAT_PASSWORD or asked interactively.";

struct Args {
    name: String,
    path: PathBuf,
    format: KeyFormat,
    password: Option<String>,
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut positional = Vec::new();
    let mut format = KeyFormat::SecureChat;
    let mut password = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--format" => format = it.next().ok_or("--format needs a value")?.parse()?,
            "--password" => password = Some(it.next().ok_or("--password needs a value")?.clone()),
            flag if flag.starts_with("--") => return Err(format!("unknown option {flag}")),
            _ => positional.push(arg.clone()),
        }
    }
    let [name, path] = <[String; 2]>::try_from(positional)
        .map_err(|_| "expected <user_name> and <private_key_file>".to_string())?;
    Ok(Args {
        name,
        path: PathBuf::from(path),
        format,
        password,
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Error: {e}\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let password = resolve_password(args.password, true)?;
    if password.is_empty() {
        return Err("password must not be empty".into());
    }
    let identity = Identity::generate(&args.name)?;
    let store = args.format.store();
    store.save(&identity, &args.path, &password)?;
    println!(
        "Generated Ed25519 key pair for '{}' (format: {})",
        args.name, args.format
    );
    println!(
        "  private key: {} (encrypted with password)",
        args.path.display()
    );
    println!("  public part: {}", store.public_path(&args.path).display());
    println!("  fingerprint: {}", identity.fingerprint());
    Ok(())
}
