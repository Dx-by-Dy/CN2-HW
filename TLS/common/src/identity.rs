//! Личность пользователя: имя и пара ключей подписи.
//!
//! Закрытый ключ хранится в файле, зашифрованном паролем:
//! Argon2id(пароль, соль) → HKDF → ключ AES-256-CTR и ключ HMAC-SHA-512
//! (шифрование, затем имитовставка). Рядом лежит `<файл>.pub` с открытым ключом.

use std::fs;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::Error;
use crate::crypto::{
    Aes256Ctr, Ed25519, HkdfSha512, HmacSha512, KeyDerivation, MacAlgorithm, SignatureScheme,
    SymmetricCipher, random_bytes,
};
use crate::hello::validate_name;
use crate::trust::fingerprint;

const PRIVATE_HEADER: &str = "SECURECHAT PRIVATE KEY v1";
const PUBLIC_HEADER: &str = "securechat-public-key-v1";
// Параметры Argon2id по умолчанию из рекомендаций OWASP.
const ARGON2_M_KIB: u32 = 19456;
const ARGON2_T: u32 = 2;
const ARGON2_P: u32 = 1;

pub struct Identity<Sig: SignatureScheme = Ed25519> {
    name: String,
    signing_key: Sig::SigningKey,
    public_key: Vec<u8>,
}

impl<Sig: SignatureScheme> Identity<Sig> {
    pub fn generate(name: &str) -> Result<Self, Error> {
        validate_name(name)?;
        let signing_key = Sig::generate()?;
        let public_key = Sig::public_key(&signing_key);
        Ok(Self {
            name: name.to_owned(),
            signing_key,
            public_key,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub fn fingerprint(&self) -> String {
        fingerprint(&self.public_key)
    }

    /// Та же пара ключей под другим именем. Нужна посреднику, который
    /// представляется каждой стороне её собеседником, но со своим ключом.
    pub fn renamed(&self, name: &str) -> Result<Self, Error> {
        validate_name(name)?;
        let secret = Sig::encode_signing_key(&self.signing_key);
        Ok(Self {
            name: name.to_owned(),
            signing_key: Sig::decode_signing_key(&secret)?,
            public_key: self.public_key.clone(),
        })
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        Sig::sign(&self.signing_key, message)
    }

    /// Путь файла открытого ключа для файла закрытого ключа.
    pub fn public_key_path(private_path: &Path) -> PathBuf {
        let mut s = private_path.as_os_str().to_owned();
        s.push(".pub");
        PathBuf::from(s)
    }

    /// Сохранение закрытого ключа (зашифрованного паролем) и открытого ключа.
    pub fn save(&self, private_path: &Path, password: &str) -> Result<(), Error> {
        let public_path = Self::public_key_path(private_path);
        for path in [private_path, public_path.as_path()] {
            if path.exists() {
                return Err(Error::KeyFile(format!("{} already exists", path.display())));
            }
        }
        let salt = random_bytes::<16>()?;
        let iv = random_bytes::<16>()?;
        let (enc_key, mac_key) = file_keys(password, &salt)?;
        let secret = Sig::encode_signing_key(&self.signing_key);
        let mut ciphertext = secret.to_vec();
        Aes256Ctr::encrypt_in_place(&enc_key, &iv, &mut ciphertext)?;
        let header = private_header::<Sig>(&self.name, &salt, &iv);
        let mac = HmacSha512::compute(&mac_key, &[header.as_bytes(), &ciphertext]);

        let private = format!(
            "{header}ciphertext: {}\nmac: {}\n",
            hex::encode(&ciphertext),
            hex::encode(mac)
        );
        write_new(private_path, &private, true)?;
        let public = format!(
            "{PUBLIC_HEADER} {} {} {}\n",
            Sig::NAME,
            hex::encode(&self.public_key),
            self.name
        );
        write_new(&public_path, &public, false)
    }

    /// Загрузка и расшифровка ключа; проверяет имя и соответствие `.pub`-файлу.
    pub fn load(name: &str, private_path: &Path, password: &str) -> Result<Self, Error> {
        validate_name(name)?;
        let text = fs::read_to_string(private_path)
            .map_err(|e| Error::KeyFile(format!("cannot read {}: {e}", private_path.display())))?;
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
            return Err(Error::KeyFile(format!(
                "key file belongs to user '{file_name}', not '{name}'"
            )));
        }

        let mut secret = Zeroizing::new(ciphertext);
        Aes256Ctr::decrypt_in_place(&enc_key, &iv, &mut secret)?;
        let signing_key = Sig::decode_signing_key(&secret)?;
        let public_key = Sig::public_key(&signing_key);
        let identity = Self {
            name: name.to_owned(),
            signing_key,
            public_key,
        };
        identity.check_public_file(&Self::public_key_path(private_path))?;
        Ok(identity)
    }

    fn check_public_file(&self, path: &Path) -> Result<(), Error> {
        let text = fs::read_to_string(path)
            .map_err(|e| Error::KeyFile(format!("cannot read {}: {e}", path.display())))?;
        let parts: Vec<&str> = text.split_whitespace().collect();
        let [PUBLIC_HEADER, alg, key, name] = parts.as_slice() else {
            return Err(Error::KeyFile(format!(
                "{} has invalid format",
                path.display()
            )));
        };
        let key = hex::decode(key)
            .map_err(|_| Error::KeyFile(format!("{} has invalid key", path.display())))?;
        if *alg != Sig::NAME || key != self.public_key || *name != self.name {
            return Err(Error::KeyFile(format!(
                "{} does not match the private key",
                path.display()
            )));
        }
        Ok(())
    }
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

/// Создание файла без перезаписи существующего; закрытый ключ — с правами 0600.
fn write_new(path: &Path, content: &str, private: bool) -> Result<(), Error> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options
        .open(path)
        .map_err(|e| Error::KeyFile(format!("cannot create {}: {e}", path.display())))?;
    file.write_all(content.as_bytes())?;
    Ok(())
}
