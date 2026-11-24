//! Собственный формат ключей SecureChat.
//!
//! Закрытый ключ хранится в текстовом файле, зашифрованном паролем:
//! Argon2id(пароль, соль) → HKDF → ключ AES-256-CTR и ключ HMAC-SHA-512
//! (шифрование, затем имитовставка; она покрывает и имя). Рядом лежит
//! `<файл>.pub` с открытым ключом и именем.

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::{KeyFormat, KeyStore, ensure_absent, name_mismatch, read_file, with_suffix, write_new};
use crate::crypto::{
    Aes256Ctr, Ed25519, HkdfSha512, HmacSha512, KeyDerivation, MacAlgorithm, SignatureScheme,
    SymmetricCipher, random_bytes,
};
use crate::hello::validate_name;
use crate::{Error, Identity};

pub(super) const PRIVATE_HEADER: &str = "SECURECHAT PRIVATE KEY v1";
const PUBLIC_HEADER: &str = "securechat-public-key-v1";
// Параметры Argon2id по умолчанию из рекомендаций OWASP.
const ARGON2_M_KIB: u32 = 19456;
const ARGON2_T: u32 = 2;
const ARGON2_P: u32 = 1;

/// Формат `securechat`.
pub struct NativeStore;

impl KeyStore for NativeStore {
    fn format(&self) -> KeyFormat {
        KeyFormat::SecureChat
    }

    fn public_path(&self, private_path: &Path) -> PathBuf {
        with_suffix(private_path, ".pub")
    }

    fn save(&self, identity: &Identity, private_path: &Path, password: &str) -> Result<(), Error> {
        save::<Ed25519>(
            identity,
            private_path,
            &self.public_path(private_path),
            password,
        )
    }

    fn load(&self, name: &str, private_path: &Path, password: &str) -> Result<Identity, Error> {
        load::<Ed25519>(
            name,
            private_path,
            &self.public_path(private_path),
            password,
        )
    }
}

fn save<Sig: SignatureScheme>(
    identity: &Identity<Sig>,
    private_path: &Path,
    public_path: &Path,
    password: &str,
) -> Result<(), Error> {
    ensure_absent(&[private_path, public_path])?;
    let salt = random_bytes::<16>()?;
    let iv = random_bytes::<16>()?;
    let (enc_key, mac_key) = file_keys(password, &salt)?;
    let mut ciphertext = identity.secret_key();
    Aes256Ctr::encrypt_in_place(&enc_key, &iv, &mut ciphertext)?;
    let header = private_header::<Sig>(identity.name(), &salt, &iv);
    let mac = HmacSha512::compute(&mac_key, &[header.as_bytes(), &ciphertext]);

    let private = format!(
        "{header}ciphertext: {}\nmac: {}\n",
        hex::encode(&ciphertext),
        hex::encode(mac)
    );
    write_new(private_path, private.as_bytes(), true)?;
    let public = format!(
        "{PUBLIC_HEADER} {} {} {}\n",
        Sig::NAME,
        hex::encode(identity.public_key()),
        identity.name()
    );
    write_new(public_path, public.as_bytes(), false)
}

fn load<Sig: SignatureScheme>(
    name: &str,
    private_path: &Path,
    public_path: &Path,
    password: &str,
) -> Result<Identity<Sig>, Error> {
    validate_name(name)?;
    let text = String::from_utf8(read_file(private_path)?)
        .map_err(|_| Error::KeyFile("private key file is not UTF-8 text".into()))?;
    let fields = parse_private(&text)?;
    let field = |k: &str| {
        fields
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.as_str())
            .ok_or_else(|| Error::KeyFile(format!("missing field '{k}'")))
    };
    let hex_field = |k: &str| {
        hex::decode(field(k)?).map_err(|_| Error::KeyFile(format!("field '{k}' is not hex")))
    };

    if field("algorithm")? != Sig::NAME {
        return Err(Error::KeyFile(format!(
            "key algorithm is not {}",
            Sig::NAME
        )));
    }
    let file_name = field("name")?;
    let salt = hex_field("salt")?;
    let iv = Aes256Ctr::iv_from_slice(&hex_field("iv")?)
        .map_err(|_| Error::KeyFile("field 'iv' has wrong length".into()))?;
    let ciphertext = hex_field("ciphertext")?;
    let mac = hex_field("mac")?;

    let (enc_key, mac_key) = file_keys(password, &salt)?;
    let header = private_header::<Sig>(file_name, &salt, &iv);
    HmacSha512::verify(&mac_key, &[header.as_bytes(), &ciphertext], &mac)
        .map_err(|_| Error::KeyFile("wrong password or corrupted private key file".into()))?;
    if file_name != name {
        return Err(name_mismatch(file_name, name));
    }

    let mut secret = Zeroizing::new(ciphertext);
    Aes256Ctr::decrypt_in_place(&enc_key, &iv, &mut secret)?;
    let identity = Identity::from_signing_key(name, Sig::decode_signing_key(&secret)?)?;
    check_public_file(&identity, public_path)?;
    Ok(identity)
}

fn check_public_file<Sig: SignatureScheme>(
    identity: &Identity<Sig>,
    path: &Path,
) -> Result<(), Error> {
    let text = String::from_utf8_lossy(&read_file(path)?).into_owned();
    let parts: Vec<&str> = text.split_whitespace().collect();
    let [PUBLIC_HEADER, alg, key, name] = parts.as_slice() else {
        return Err(Error::KeyFile(format!(
            "{} has invalid format",
            path.display()
        )));
    };
    let key = hex::decode(key)
        .map_err(|_| Error::KeyFile(format!("{} has invalid key", path.display())))?;
    if *alg != Sig::NAME || key != identity.public_key() || *name != identity.name() {
        return Err(Error::KeyFile(format!(
            "{} does not match the private key",
            path.display()
        )));
    }
    Ok(())
}

fn private_header<Sig: SignatureScheme>(name: &str, salt: &[u8], iv: &[u8]) -> String {
    format!(
        "{PRIVATE_HEADER}\nname: {name}\nalgorithm: {}\n\
         kdf: argon2id m={ARGON2_M_KIB} t={ARGON2_T} p={ARGON2_P}\n\
         cipher: AES-256-CTR\nintegrity: HMAC-SHA-512\nsalt: {}\niv: {}\n",
        Sig::NAME,
        hex::encode(salt),
        hex::encode(iv)
    )
}

fn parse_private(text: &str) -> Result<Vec<(String, String)>, Error> {
    let mut lines = text.lines();
    if lines.next() != Some(PRIVATE_HEADER) {
        return Err(Error::KeyFile("not a SecureChat private key file".into()));
    }
    let mut fields = Vec::new();
    for line in lines.filter(|l| !l.trim().is_empty()) {
        let (k, v) = line
            .split_once(": ")
            .ok_or_else(|| Error::KeyFile(format!("bad line '{line}'")))?;
        if fields.iter().any(|(key, _)| key == k) {
            return Err(Error::KeyFile(format!("duplicate field '{k}'")));
        }
        fields.push((k.to_owned(), v.to_owned()));
    }
    // Параметры KDF зафиксированы версией формата.
    let kdf = format!("argon2id m={ARGON2_M_KIB} t={ARGON2_T} p={ARGON2_P}");
    if !fields.iter().any(|(k, v)| k == "kdf" && *v == kdf) {
        return Err(Error::KeyFile(
            "unsupported key derivation parameters".into(),
        ));
    }
    Ok(fields)
}

type FileKeys = (
    <Aes256Ctr as SymmetricCipher>::Key,
    <HmacSha512 as MacAlgorithm>::Key,
);

fn file_keys(password: &str, salt: &[u8]) -> Result<FileKeys, Error> {
    let params = argon2::Params::new(ARGON2_M_KIB, ARGON2_T, ARGON2_P, Some(32))
        .map_err(|e| Error::Crypto(format!("Argon2 parameters: {e}")))?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut master = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password.as_bytes(), salt, master.as_mut())
        .map_err(|e| Error::Crypto(format!("Argon2: {e}")))?;
    let mut enc_key = Zeroizing::new(vec![0u8; 32]);
    let mut mac_key = Zeroizing::new(vec![0u8; 64]);
    HkdfSha512::derive(
        salt,
        master.as_ref(),
        b"securechat key file enc",
        &mut enc_key,
    )?;
    HkdfSha512::derive(
        salt,
        master.as_ref(),
        b"securechat key file mac",
        &mut mac_key,
    )?;
    Ok((Aes256Ctr::new_key(&enc_key)?, HmacSha512::new_key(&mac_key)))
}
