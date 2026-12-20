use crate::common;

use common::{open_with_age, paths, storages};
use kessl_core::vault::{Access, Entry, Error, KeyPair, Secret, Storage, Vault};
use object_store::{ObjectStoreExt, path::Path};
use serde_json::json;
use tempfile::TempDir;

/// A new vault with one entry, and its server key and its recovery key.
async fn vault_with_a_note(storage: &Storage) -> (Vault, KeyPair, KeyPair) {
    let server_key = KeyPair::generate();
    let recovery_key = KeyPair::generate();
    let vault: Vault = Vault::create(storage.clone(), &server_key, &recovery_key)
        .await
        .unwrap();

    let secret = Secret::Note {
        text: "the spare key is under the mat".to_owned(),
    };
    let mut note = Entry::new("example.com", "todo", secret, 1_766_188_800);
    note.id = "00".to_owned();
    vault.put(&note).await.unwrap();

    (vault, server_key, recovery_key)
}

#[tokio::test]
async fn a_service_key_alone_opens_the_vault() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let (vault, _, _) = vault_with_a_note(&storage).await;
        let (made, service_key) = vault
            .add_service_key("ci", Access::Read, 1_766_188_900)
            .await
            .unwrap();
        drop(vault);

        // The text is all that an agent holds.
        let service_key = KeyPair::from_text(&service_key.to_text()).unwrap();
        let (opened, key): (Vault, _) = Vault::open_with_service_key(storage, &service_key)
            .await
            .unwrap();

        assert_eq!(key, made);
        assert_eq!((key.name.as_str(), key.access), ("ci", Access::Read));
        assert_eq!(key.created, 1_766_188_900);
        let entries = opened.list_all().await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(opened.get("example.com", "00").await.unwrap(), entries[0]);
    }
}

#[tokio::test]
async fn the_file_of_a_service_key_is_beside_the_vault_with_a_slot_for_each_key() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let (vault, server_key, recovery_key) = vault_with_a_note(&storage).await;
        let (made, service_key) = vault
            .add_service_key("deploy", Access::Write, 1_766_188_900)
            .await
            .unwrap();

        let path = format!("service-keys/{}.age", made.id);
        assert!(paths(&storage).await.contains(&path));
        assert_eq!(made.id.len(), 32);

        // Plain `age` opens the file with each of the three keys, and with no other key.
        let content = json!({
            "version": 1,
            "name": "deploy",
            "access": "write",
            "created": 1_766_188_900,
            "server_key": server_key.to_text(),
        });
        for key in [&service_key, &server_key, &recovery_key] {
            assert_eq!(open_with_age(&storage, &path, key).await, content);
        }
        let file = common::read(&storage, &path).await;
        let other: age::pq::Identity = KeyPair::generate().to_text().parse().unwrap();
        assert!(matches!(
            age::decrypt(&other, &file),
            Err(age::DecryptError::NoMatchingKeys)
        ));
    }
}

#[tokio::test]
async fn the_list_gives_each_service_key_without_the_key_the_oldest_first() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let (vault, _, _) = vault_with_a_note(&storage).await;
        assert_eq!(vault.service_keys().await.unwrap(), []);

        let (newer, _) = vault.add_service_key("b", Access::Write, 20).await.unwrap();
        let (older, _) = vault.add_service_key("c", Access::Read, 10).await.unwrap();
        let (same_time, _) = vault.add_service_key("a", Access::Read, 20).await.unwrap();

        let listed = vault.service_keys().await.unwrap();
        assert_eq!(listed, [older, same_time, newer]);
        assert_eq!(
            json!(listed[0]),
            json!({"id": listed[0].id, "name": "c", "access": "read", "created": 10})
        );

        // The entries of the vault are the same as before.
        assert_eq!(vault.list_all().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn a_name_has_one_service_key() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let (vault, _, _) = vault_with_a_note(&storage).await;
        vault.add_service_key("ci", Access::Read, 10).await.unwrap();

        let again = vault.add_service_key("ci", Access::Write, 20).await;

        assert!(matches!(again, Err(Error::NameTaken)));
        assert_eq!(vault.service_keys().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn a_removed_service_key_opens_nothing() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let (vault, _, _) = vault_with_a_note(&storage).await;
        let (kept, kept_key) = vault.add_service_key("a", Access::Read, 10).await.unwrap();
        let (removed, removed_key) = vault.add_service_key("b", Access::Read, 20).await.unwrap();

        vault.remove_service_key(&removed.id).await.unwrap();

        let opened: Result<(Vault, _), _> =
            Vault::open_with_service_key(storage.clone(), &removed_key).await;
        assert!(matches!(opened, Err(Error::NoServiceKey)));
        let opened: Result<(Vault, _), _> =
            Vault::open_with_service_key(storage.clone(), &kept_key).await;
        assert!(opened.is_ok());
        assert_eq!(vault.service_keys().await.unwrap(), [kept]);

        for no_key in [removed.id.as_str(), "00", "", "../vault/meta"] {
            let removed = vault.remove_service_key(no_key).await;
            assert!(matches!(removed, Err(Error::NoServiceKey)), "{no_key:?}");
        }
        assert!(paths(&storage).await.contains(&"vault/meta.age".to_owned()));
    }
}

#[tokio::test]
async fn a_key_pair_that_is_no_service_key_opens_nothing() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let (vault, server_key, recovery_key) = vault_with_a_note(&storage).await;
        vault.add_service_key("ci", Access::Read, 10).await.unwrap();

        for key in [&KeyPair::generate(), &server_key, &recovery_key] {
            let opened: Result<(Vault, _), _> =
                Vault::open_with_service_key(storage.clone(), key).await;
            assert!(matches!(opened, Err(Error::NoServiceKey)));
        }
    }
}

#[tokio::test]
async fn a_service_key_opens_only_the_file_that_was_made_for_it() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let (vault, _, _) = vault_with_a_note(&storage).await;
        let (read, read_key) = vault.add_service_key("r", Access::Read, 10).await.unwrap();
        let (write, _) = vault.add_service_key("w", Access::Write, 20).await.unwrap();

        // Who can write to the storage puts the file of the other key in the place of this one.
        let file_of = |id: &str| Path::from(format!("service-keys/{id}.age"));
        storage
            .copy(&file_of(&write.id), &file_of(&read.id))
            .await
            .unwrap();

        let opened: Result<(Vault, _), _> =
            Vault::open_with_service_key(storage.clone(), &read_key).await;
        assert!(matches!(opened, Err(Error::NoServiceKey)));
    }
}

#[tokio::test]
async fn a_new_server_key_makes_every_service_key_useless() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let (vault, _, recovery_key) = vault_with_a_note(&storage).await;
        let (_, service_key) = vault.add_service_key("ci", Access::Read, 10).await.unwrap();
        drop(vault);

        // The vault gets a new server key, and the file of the service key stays.
        let new_server_key = KeyPair::generate();
        storage.delete(&Path::from("vault/meta.age")).await.unwrap();
        let vault: Vault = Vault::create(storage.clone(), &new_server_key, &recovery_key)
            .await
            .unwrap();

        let opened: Result<(Vault, _), _> =
            Vault::open_with_service_key(storage.clone(), &service_key).await;
        assert!(matches!(opened, Err(Error::NoServiceKey)));
        assert_eq!(vault.service_keys().await.unwrap(), []);
    }
}
