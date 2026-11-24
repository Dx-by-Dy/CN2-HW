//! Хранилище ключей: оба формата, проверки при загрузке, совместимость с OpenSSL.

use std::path::PathBuf;

use common::keystore::{self, KeyFormat, pem};
use common::{Error, Identity};
use openssl::pkey::PKey;
use openssl::symm::Cipher;

/// Свежий каталог для одного теста.
fn temp_dir(test: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("securechat-keystore-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn is_key_file_error<T>(r: Result<T, Error>) -> bool {
    matches!(r, Err(Error::KeyFile(_)))
}

fn roundtrip(format: KeyFormat) {
    let dir = temp_dir(&format!("roundtrip-{format}"));
    let path = dir.join("carol.key");
    let store = format.store();
    let carol = Identity::generate("carol").unwrap();
    store.save(&carol, &path, "secret").unwrap();
    assert!(store.public_path(&path).exists());
    assert!(
        is_key_file_error(store.save(&carol, &path, "secret")),
        "existing key file must not be overwritten"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "private key must be readable only by its owner"
        );
    }

    assert_eq!(KeyFormat::detect(&path).unwrap(), format);
    let loaded = keystore::load("carol", &path, "secret").unwrap();
    assert_eq!(loaded.public_key(), carol.public_key());
    assert_eq!(loaded.certificate().is_some(), format == KeyFormat::Pem);
    assert!(is_key_file_error(keystore::load("carol", &path, "wrong")));
    assert!(is_key_file_error(keystore::load("dave", &path, "secret")));
}

#[test]
fn securechat_format_roundtrip() {
    roundtrip(KeyFormat::SecureChat);
}

#[test]
fn pem_format_roundtrip() {
    roundtrip(KeyFormat::Pem);
}

/// Открытая часть от другого ключа обнаруживается в обоих форматах.
#[test]
fn foreign_public_part_is_rejected() {
    for format in KeyFormat::ALL {
        let dir = temp_dir(&format!("foreign-{format}"));
        let store = format.store();
        let (a, b) = (dir.join("a.key"), dir.join("b.key"));
        store
            .save(&Identity::generate("carol").unwrap(), &a, "pw")
            .unwrap();
        store
            .save(&Identity::generate("carol").unwrap(), &b, "pw")
            .unwrap();
        std::fs::copy(store.public_path(&b), store.public_path(&a)).unwrap();
        assert!(is_key_file_error(store.load("carol", &a, "pw")), "{format}");
    }
}

/// Имя в сертификате защищено его подписью: правка CN ломает подпись.
#[test]
fn tampered_certificate_name_is_rejected() {
    let dir = temp_dir("tampered-cn");
    let path = dir.join("carol.pem");
    KeyFormat::Pem
        .store()
        .save(&Identity::generate("carol").unwrap(), &path, "pw")
        .unwrap();
    let cert_path = KeyFormat::Pem.store().public_path(&path);
    let der = openssl::x509::X509::from_pem(&std::fs::read(&cert_path).unwrap())
        .unwrap()
        .to_der()
        .unwrap();
    // Одинаковая длина имени: меняется только содержимое CN в подписанной части.
    let at = der.windows(5).position(|w| w == b"carol").unwrap();
    let mut forged = der.clone();
    forged[at..at + 5].copy_from_slice(b"admin");
    let forged = openssl::x509::X509::from_der(&forged).unwrap();
    std::fs::write(&cert_path, forged.to_pem().unwrap()).unwrap();
    assert!(is_key_file_error(
        KeyFormat::Pem.store().load("admin", &path, "pw")
    ));
    assert!(is_key_file_error(
        KeyFormat::Pem.store().load("carol", &path, "pw")
    ));
}

/// Ключ, зашифрованный самим OpenSSL (PKCS#8 с PBKDF2), и сертификат к нему
/// загружаются форматом `pem`.
#[test]
fn key_encrypted_by_openssl_is_accepted() {
    let dir = temp_dir("openssl-key");
    let path = dir.join("erin.pem");
    let key = PKey::generate_ed25519().unwrap();
    let encrypted = key
        .private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), b"pw")
        .unwrap();
    std::fs::write(&path, encrypted).unwrap();
    let cert = pem::self_signed_certificate("erin", &key).unwrap();
    std::fs::write(
        KeyFormat::Pem.store().public_path(&path),
        cert.to_pem().unwrap(),
    )
    .unwrap();

    let loaded = keystore::load("erin", &path, "pw").unwrap();
    assert_eq!(
        loaded.public_key(),
        key.raw_public_key().unwrap().as_slice()
    );
}

/// Незашифрованный ключ не принимается: пароль ничего бы не защищал.
#[test]
fn unencrypted_key_is_rejected() {
    let dir = temp_dir("plain-key");
    let path = dir.join("plain.pem");
    let key = PKey::generate_ed25519().unwrap();
    std::fs::write(&path, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    assert!(is_key_file_error(KeyFormat::detect(&path)));
    assert!(is_key_file_error(
        KeyFormat::Pem.store().load("erin", &path, "pw")
    ));
}

/// Наш PKCS#8 расшифровывает сам OpenSSL, а ключ совпадает с исходным.
#[test]
fn our_pkcs8_is_readable_by_openssl() {
    let dir = temp_dir("our-pkcs8");
    let path = dir.join("frank.pem");
    let frank = Identity::generate("frank").unwrap();
    KeyFormat::Pem.store().save(&frank, &path, "pw").unwrap();
    let text = std::fs::read(&path).unwrap();
    let key = PKey::private_key_from_pem_passphrase(&text, b"pw").unwrap();
    assert_eq!(key.raw_public_key().unwrap(), frank.public_key());
    assert!(PKey::private_key_from_pem_passphrase(&text, b"bad").is_err());
}
