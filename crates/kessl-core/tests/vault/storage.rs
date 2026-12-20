use crate::common;

use common::secret_of_every_kind;
use kessl_core::vault::{Entry, Error, KeyPair, Vault, storage_from_url};
use tempfile::TempDir;

const NOW: u64 = 1766188800;

#[tokio::test]
async fn a_file_url_is_a_local_folder_that_keeps_the_vault() {
    let folder = TempDir::new().unwrap();
    let url = format!("file://{}/not/made/yet", folder.path().display());
    let server_key = KeyPair::generate();
    let entry = Entry::new(
        "example.com",
        "alice",
        secret_of_every_kind().remove(0),
        NOW,
    );

    let first: Vault = Vault::create(
        storage_from_url(&url, []).unwrap(),
        &server_key,
        &KeyPair::generate(),
    )
    .await
    .unwrap();
    first.put(&entry).await.unwrap();
    drop(first);

    let second: Vault = Vault::open(storage_from_url(&url, []).unwrap(), &server_key)
        .await
        .unwrap();
    assert_eq!(second.list_all().await.unwrap(), [entry]);
    assert!(folder.path().join("not/made/yet/vault/meta.age").is_file());
}

#[tokio::test]
async fn a_memory_url_is_a_storage_that_ends_with_the_value_that_holds_it() {
    let server_key = KeyPair::generate();
    let _: Vault = Vault::create(
        storage_from_url("memory:///", []).unwrap(),
        &server_key,
        &KeyPair::generate(),
    )
    .await
    .unwrap();

    let other: Result<Vault, Error> =
        Vault::open(storage_from_url("memory:///", []).unwrap(), &server_key).await;

    assert!(matches!(other, Err(Error::NoVault)));
}

#[test]
fn text_that_is_no_url_is_refused() {
    let storage = storage_from_url("the folder over there", []);

    assert!(matches!(storage, Err(Error::InvalidUrl(_))));
}

#[test]
fn a_url_of_a_storage_that_kessl_does_not_have_is_refused() {
    let storage = storage_from_url("gopher://example.com/vault", []);

    assert!(matches!(storage, Err(Error::Storage(_))));
}

#[cfg(not(feature = "s3"))]
#[test]
fn an_s3_url_is_refused_without_the_cargo_feature_s3() {
    let storage = storage_from_url("s3://bucket/kessl", []);

    assert!(matches!(storage, Err(Error::Storage(_))));
}

#[cfg(feature = "s3")]
mod s3 {
    use super::*;

    fn option(name: &str, value: &str) -> (String, String) {
        (name.to_owned(), value.to_owned())
    }

    #[test]
    fn an_s3_url_is_a_storage_with_the_cargo_feature_s3() {
        let options = [
            option("aws_access_key_id", "an id"),
            option("aws_secret_access_key", "a key"),
            option("aws_region", "auto"),
            option("aws_endpoint", "https://s3.example.com"),
        ];

        let storage = storage_from_url("s3://bucket/kessl", options);

        assert!(storage.is_ok());
    }

    #[tokio::test]
    #[ignore = "needs a storage with the S3 API: KESSL_TEST_S3_URL is its URL, such as \
                s3://bucket/folder, and the AWS_* variables are its settings"]
    async fn a_vault_lives_in_a_storage_with_the_s3_api() {
        let url = std::env::var("KESSL_TEST_S3_URL").unwrap();
        let run = hex::encode(std::process::id().to_be_bytes());
        let url = format!("{url}/{run}-{NOW}");
        let storage = storage_from_url(&url, std::env::vars()).unwrap();
        let server_key = KeyPair::generate();

        let vault: Vault = Vault::create(storage.clone(), &server_key, &KeyPair::generate())
            .await
            .unwrap();
        let second: Result<Vault, Error> =
            Vault::create(storage.clone(), &server_key, &KeyPair::generate()).await;
        assert!(matches!(second, Err(Error::VaultExists)));

        let mut entries: Vec<Entry> = secret_of_every_kind()
            .into_iter()
            .map(|secret| Entry::new("example.com", "alice", secret, NOW))
            .collect();
        entries.sort_by(|a, b| a.id.cmp(&b.id));
        for entry in &entries {
            vault.put(entry).await.unwrap();
        }

        let reopened: Vault = Vault::open(storage, &server_key).await.unwrap();
        let mut listed = reopened.list("example.com").await.unwrap();
        let mut listed_all = reopened.list_all().await.unwrap();
        listed.sort_by(|a, b| a.id.cmp(&b.id));
        listed_all.sort_by(|a, b| a.id.cmp(&b.id));
        assert_eq!(listed, entries);
        assert_eq!(listed_all, entries);
        assert_eq!(reopened.list("bank.example").await.unwrap(), []);

        for entry in &entries {
            assert_eq!(
                &reopened.get("example.com", &entry.id).await.unwrap(),
                entry
            );
            reopened
                .delete("example.com", &entry.id, NOW)
                .await
                .unwrap();

            let got = reopened.get("example.com", &entry.id).await;
            let deleted_again = reopened.delete("example.com", &entry.id, NOW).await;
            assert!(matches!(got, Err(Error::NotFound)));
            assert!(matches!(deleted_again, Err(Error::NotFound)));
        }
        assert_eq!(reopened.list_all().await.unwrap(), []);
    }
}
