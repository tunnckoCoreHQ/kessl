#![allow(dead_code)]

use kessl_vault::{KeyPair, Storage, storage_from_url};
use object_store::{ObjectStoreExt, path::Path};
use tempfile::TempDir;

/// The two storages that every test of the vault runs against: a temp folder
/// and the in-memory storage.
pub fn storages(folder: &TempDir) -> [Storage; 2] {
    let folder_url = format!("file://{}", folder.path().display());

    [
        storage_from_url(&folder_url, []).unwrap(),
        storage_from_url("memory:///", []).unwrap(),
    ]
}

/// The public text of a key pair, taken from `age` and not from kessl.
pub fn recipient(key_pair: &KeyPair) -> String {
    age_identity(key_pair).to_public().to_string()
}

/// Opens a file of the storage with one key pair through plain `age`.
pub async fn open_with_age(storage: &Storage, path: &str, key_pair: &KeyPair) -> serde_json::Value {
    let file = read(storage, path).await;
    let plaintext = age::decrypt(&age_identity(key_pair), &file).unwrap();

    serde_json::from_slice(&plaintext).unwrap()
}

pub async fn read(storage: &Storage, path: &str) -> Vec<u8> {
    let result = storage.get(&Path::from(path)).await.unwrap();

    result.bytes().await.unwrap().to_vec()
}

fn age_identity(key_pair: &KeyPair) -> age::pq::Identity {
    key_pair.to_text().parse().unwrap()
}

/// Every path of the storage, as the storage shows it.
pub async fn paths(storage: &Storage) -> Vec<String> {
    use futures_util::TryStreamExt;

    let files: Vec<_> = storage.list(None).try_collect().await.unwrap();

    files
        .into_iter()
        .map(|file| file.location.to_string())
        .collect()
}

/// One secret of every kind. A new kind does not compile here until it has
/// a secret in this list.
pub fn secret_of_every_kind() -> Vec<kessl_vault::Secret> {
    use kessl_vault::{Algorithm, Secret};

    let secrets = vec![
        Secret::Note {
            text: "the spare key is under the mat".to_owned(),
        },
        Secret::ApiKey {
            key: "sk-live-123".to_owned(),
        },
        Secret::Password {
            username: Some("alice".to_owned()),
            password: "correct horse".to_owned(),
        },
        Secret::Totp {
            key: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_owned(),
            digits: 6,
            period: 30,
            algorithm: Algorithm::Sha1,
        },
        Secret::Hotp {
            key: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_owned(),
            digits: 6,
            counter: 0,
            algorithm: Algorithm::Sha1,
        },
        Secret::Passkey {
            credential: vec![0xa1, 0x01, 0x02, 0xff],
        },
        Secret::Seed { seed: [7; 32] },
    ];

    for secret in &secrets {
        match secret {
            Secret::Note { .. }
            | Secret::ApiKey { .. }
            | Secret::Password { .. }
            | Secret::Totp { .. }
            | Secret::Hotp { .. }
            | Secret::Passkey { .. }
            | Secret::Seed { .. } => {}
        }
    }

    secrets
}
