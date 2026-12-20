use crate::common;

use base64::{Engine, prelude::BASE64_STANDARD};
use common::{
    StopsAfter, open_with_age, opens, paths, read, recipient, secret_of_every_kind, storages,
};
use kessl_core::vault::{Entry, Error, KeyPair, Storage, Vault, replace_server_key};
use serde_json::json;
use tempfile::TempDir;

#[tokio::test]
async fn a_new_vault_opens_with_its_server_key() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let server_key = KeyPair::generate();
        let recovery_key = KeyPair::generate();

        let created: Result<Vault, Error> =
            Vault::create(storage.clone(), &server_key, &recovery_key).await;
        let opened: Result<Vault, Error> = Vault::open(storage, &server_key).await;

        assert!(created.is_ok());
        assert!(opened.is_ok());
    }
}

#[tokio::test]
async fn a_vault_does_not_open_with_another_key() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let _: Vault = Vault::create(storage.clone(), &KeyPair::generate(), &KeyPair::generate())
            .await
            .unwrap();

        let opened: Result<Vault, Error> = Vault::open(storage, &KeyPair::generate()).await;

        assert!(matches!(opened, Err(Error::NoSlot)));
    }
}

#[tokio::test]
async fn a_storage_with_no_vault_does_not_open() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let opened: Result<Vault, Error> = Vault::open(storage, &KeyPair::generate()).await;

        assert!(matches!(opened, Err(Error::NoVault)));
    }
}

#[tokio::test]
async fn a_storage_that_holds_a_vault_takes_no_new_vault() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let server_key = KeyPair::generate();
        let _: Vault = Vault::create(storage.clone(), &server_key, &KeyPair::generate())
            .await
            .unwrap();

        let second: Result<Vault, Error> =
            Vault::create(storage.clone(), &KeyPair::generate(), &KeyPair::generate()).await;

        assert!(matches!(second, Err(Error::VaultExists)));
        assert!(
            Vault::<kessl_core::vault::Secret>::open(storage, &server_key)
                .await
                .is_ok()
        );
    }
}

#[tokio::test]
async fn the_meta_file_opens_with_the_recovery_key_alone_through_plain_age() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let server_key = KeyPair::generate();
        let recovery_key = KeyPair::generate();
        let _: Vault = Vault::create(storage.clone(), &server_key, &recovery_key)
            .await
            .unwrap();

        let meta = open_with_age(&storage, "vault/meta.age", &recovery_key).await;

        let site_key = BASE64_STANDARD
            .decode(meta["site_key"].as_str().unwrap())
            .unwrap();
        assert_eq!(meta["version"], 1);
        assert_eq!(site_key.len(), 32);
        assert_eq!(
            meta["recipients"],
            json!([recipient(&server_key), recipient(&recovery_key)])
        );
        assert_eq!(meta.as_object().unwrap().len(), 3);
    }
}

#[tokio::test]
async fn the_meta_file_is_an_age_file_in_the_binary_format() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let _: Vault = Vault::create(storage.clone(), &KeyPair::generate(), &KeyPair::generate())
            .await
            .unwrap();

        let file = read(&storage, "vault/meta.age").await;

        assert!(file.starts_with(b"age-encryption.org/v1\n"));
    }
}

#[tokio::test]
async fn a_vault_in_a_folder_is_a_tree_of_files_in_that_folder() {
    let folder = TempDir::new().unwrap();
    let [storage, _] = storages(&folder);

    let _: Vault = Vault::create(storage, &KeyPair::generate(), &KeyPair::generate())
        .await
        .unwrap();

    assert!(folder.path().join("vault/meta.age").is_file());
}

/// Makes a vault with one entry of every kind, each in its own site.
async fn make_vault_with_entries(storage: &Storage, server_key: &KeyPair, recovery_key: &KeyPair) {
    let vault: Vault = Vault::create(storage.clone(), server_key, recovery_key)
        .await
        .unwrap();

    for (number, secret) in secret_of_every_kind().into_iter().enumerate() {
        let site = format!("site-{number}.example");
        let entry = Entry::new(&site, "alice", secret, 1766188800);
        vault.put(&entry).await.unwrap();
    }
}

/// Gives a second server key a slot in every file of a vault.
async fn add_server_key(storage: &Storage, server_key: &KeyPair, second_key: &KeyPair) {
    let vault: Vault = Vault::open(storage.clone(), server_key).await.unwrap();

    vault.add_recipient(&second_key.recipient()).await.unwrap();
}

/// The entries that a server key opens, in the order of their ids.
async fn entries_of(storage: &Storage, server_key: &KeyPair) -> Vec<Entry> {
    let vault: Vault = Vault::open(storage.clone(), server_key).await.unwrap();

    let mut entries = vault.list_all().await.unwrap();
    entries.sort_by(|a, b| a.id.cmp(&b.id));

    entries
}

/// The path and the bytes of every file of the storage, in the order of the paths.
async fn files_of(storage: &Storage) -> Vec<(String, Vec<u8>)> {
    let mut paths = paths(storage).await;
    paths.sort();

    let mut files = Vec::new();
    for path in paths {
        let bytes = read(storage, &path).await;
        files.push((path, bytes));
    }

    files
}

#[tokio::test]
async fn the_recovery_key_gives_the_only_server_a_new_server_key() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let old_key = KeyPair::generate();
        let recovery_key = KeyPair::generate();
        let new_key = KeyPair::generate();
        make_vault_with_entries(&storage, &old_key, &recovery_key).await;
        let entries = entries_of(&storage, &old_key).await;
        let files = files_of(&storage).await;

        replace_server_key(&storage, &recovery_key, None, &new_key)
            .await
            .unwrap();

        assert_eq!(entries_of(&storage, &new_key).await, entries);
        assert_eq!(files_of(&storage).await.len(), files.len());
        for (path, _) in &files {
            assert!(!opens(&storage, path, &old_key).await, "{path}");
            assert!(opens(&storage, path, &recovery_key).await, "{path}");
        }
        let meta = open_with_age(&storage, "vault/meta.age", &recovery_key).await;
        assert_eq!(
            meta["recipients"],
            json!([recipient(&new_key), recipient(&recovery_key)])
        );
    }
}

#[tokio::test]
async fn a_new_server_key_keeps_the_slots_of_the_recovery_key_and_of_the_other_servers() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let first_key = KeyPair::generate();
        let recovery_key = KeyPair::generate();
        let second_key = KeyPair::generate();
        let new_key = KeyPair::generate();
        make_vault_with_entries(&storage, &first_key, &recovery_key).await;
        add_server_key(&storage, &first_key, &second_key).await;
        let entries = entries_of(&storage, &second_key).await;

        let replaced_by_itself = KeyPair::generate();
        replace_server_key(&storage, &second_key, None, &replaced_by_itself)
            .await
            .unwrap_err();
        replace_server_key(
            &storage,
            &second_key,
            Some(&second_key.recipient()),
            &replaced_by_itself,
        )
        .await
        .unwrap();
        replace_server_key(
            &storage,
            &recovery_key,
            Some(&first_key.recipient()),
            &new_key,
        )
        .await
        .unwrap();

        for server_key in [&new_key, &replaced_by_itself] {
            assert_eq!(entries_of(&storage, server_key).await, entries);
        }
        for (path, _) in files_of(&storage).await {
            assert!(!opens(&storage, &path, &first_key).await, "{path}");
            assert!(!opens(&storage, &path, &second_key).await, "{path}");
            assert!(opens(&storage, &path, &recovery_key).await, "{path}");
        }
        let meta = open_with_age(&storage, "vault/meta.age", &recovery_key).await;
        let in_their_slots = [&new_key, &recovery_key, &replaced_by_itself].map(recipient);
        assert_eq!(meta["recipients"], json!(in_their_slots));
    }
}

#[tokio::test]
async fn a_run_that_stops_halfway_loses_no_file_and_a_second_run_finishes() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let old_key = KeyPair::generate();
        let recovery_key = KeyPair::generate();
        let first_key = KeyPair::generate();
        let second_key = KeyPair::generate();
        make_vault_with_entries(&storage, &old_key, &recovery_key).await;
        let entries = entries_of(&storage, &old_key).await;
        let files = files_of(&storage).await;

        let stopping = StopsAfter::writes(3, &storage);
        let stopped = replace_server_key(&stopping, &old_key, None, &first_key).await;

        assert!(matches!(stopped, Err(Error::Storage(_))));
        for (path, _) in &files {
            assert!(opens(&storage, path, &recovery_key).await, "{path}");
        }
        let shut_out: Result<Vault, Error> = Vault::open(storage.clone(), &old_key).await;
        assert!(matches!(shut_out, Err(Error::NoSlot)));
        let stale = replace_server_key(&storage, &old_key, None, &second_key).await;
        assert!(matches!(stale, Err(Error::NoSlot)));

        replace_server_key(
            &storage,
            &recovery_key,
            Some(&first_key.recipient()),
            &second_key,
        )
        .await
        .unwrap();

        assert_eq!(entries_of(&storage, &second_key).await, entries);
        for (path, _) in &files {
            assert!(!opens(&storage, path, &old_key).await, "{path}");
            assert!(!opens(&storage, path, &first_key).await, "{path}");
            assert!(opens(&storage, path, &recovery_key).await, "{path}");
        }
    }
}

#[tokio::test]
async fn a_key_that_may_not_replace_the_server_key_changes_no_file() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let first_key = KeyPair::generate();
        let second_key = KeyPair::generate();
        make_vault_with_entries(&storage, &first_key, &KeyPair::generate()).await;
        add_server_key(&storage, &first_key, &second_key).await;
        let files = files_of(&storage).await;
        let first = first_key.recipient();
        let new_key = KeyPair::generate();

        let no_slot = replace_server_key(&storage, &KeyPair::generate(), None, &new_key).await;
        let other_server = replace_server_key(&storage, &second_key, Some(&first), &new_key).await;
        let not_a_server =
            replace_server_key(&storage, &first_key, Some("age1pq1x"), &new_key).await;
        let which_one = replace_server_key(&storage, &first_key, None, &new_key).await;

        assert!(matches!(no_slot, Err(Error::NoSlot)));
        assert!(matches!(other_server, Err(Error::WrongRecoveryKey)));
        assert!(matches!(not_a_server, Err(Error::NoSlot)));
        let Err(Error::WhichServerKey(server_keys)) = which_one else {
            panic!("{which_one:?}");
        };
        assert_eq!(server_keys, [first, second_key.recipient()]);
        assert_eq!(files_of(&storage).await, files);
    }
}

#[tokio::test]
async fn a_storage_with_no_vault_gets_no_new_server_key() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let recovery_key = KeyPair::generate();

        let refused = replace_server_key(&storage, &recovery_key, None, &KeyPair::generate()).await;

        assert!(matches!(refused, Err(Error::NoVault)));
        assert_eq!(files_of(&storage).await, []);
    }
}
