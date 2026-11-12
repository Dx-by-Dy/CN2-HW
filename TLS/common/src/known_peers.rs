//! Файл известных пользователей: строки `<имя> <алгоритм> <открытый ключ hex>`.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::Error;
use crate::hello::validate_name;

pub struct KnownPeers {
    path: PathBuf,
    peers: BTreeMap<String, Vec<u8>>,
}

impl KnownPeers {
    /// Загрузка; отсутствующий файл означает пустой список.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let mut peers = BTreeMap::new();
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => {
                return Err(Error::Other(format!("cannot read {}: {e}", path.display())));
            }
        };
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let bad = || Error::Other(format!("{}:{}: invalid entry", path.display(), n + 1));
            let parts: Vec<&str> = line.split_whitespace().collect();
            let [name, _alg, key] = parts.as_slice() else {
                return Err(bad());
            };
            validate_name(name).map_err(|_| bad())?;
            peers.insert((*name).to_owned(), hex::decode(key).map_err(|_| bad())?);
        }
        Ok(Self {
            path: path.to_owned(),
            peers,
        })
    }

    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.peers.get(name).map(Vec::as_slice)
    }

    /// Добавление или замена ключа с немедленным сохранением файла.
    pub fn insert(&mut self, name: &str, algorithm: &str, key: &[u8]) -> Result<(), Error> {
        self.peers.insert(name.to_owned(), key.to_vec());
        let mut text = String::from("# SecureChat known peers: <name> <algorithm> <public key>\n");
        for (name, key) in &self.peers {
            text.push_str(&format!("{name} {algorithm} {}\n", hex::encode(key)));
        }
        // Запись через временный файл, чтобы не оставить файл недописанным.
        let tmp = self.path.with_extension("tmp");
        fs::write(&tmp, text)
            .and_then(|_| fs::rename(&tmp, &self.path))
            .map_err(|e| Error::Other(format!("cannot save {}: {e}", self.path.display())))
    }
}
