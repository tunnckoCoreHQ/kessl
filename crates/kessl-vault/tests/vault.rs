mod common;

use base64::{Engine, prelude::BASE64_STANDARD};
use common::{open_with_age, read, recipient, storages};
use kessl_vault::{Error, KeyPair, Vault};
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

        assert!(matches!(opened, Err(Error::Decrypt(_))));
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
            Vault::<kessl_vault::Secret>::open(storage, &server_key)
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
