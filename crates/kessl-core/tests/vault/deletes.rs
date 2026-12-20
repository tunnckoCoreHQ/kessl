//! A delete removes the file of the entry.

use crate::common;

use common::{paths, storages};
use kessl_core::vault::{Entry, Error, KeyPair, Secret, Storage, Vault};
use tempfile::TempDir;

const NOW: u64 = 1766188800;

fn note(text: &str) -> Entry {
    let secret = Secret::Note {
        text: text.to_owned(),
    };

    Entry::new("example.com", "alice", secret, NOW)
}

async fn entry_paths(storage: &Storage) -> Vec<String> {
    let mut paths = paths(storage).await;
    paths.retain(|path| path != "vault/meta.age");
    paths.sort();

    paths
}

#[tokio::test]
async fn a_delete_removes_the_file_of_the_entry_and_no_other_file() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault: Vault =
            Vault::create(storage.clone(), &KeyPair::generate(), &KeyPair::generate())
                .await
                .unwrap();
        let deleted = note("deleted");
        vault.put(&deleted).await.unwrap();
        let deleted_path = entry_paths(&storage).await.remove(0);
        let kept = note("kept");
        vault.put(&kept).await.unwrap();
        let mut kept_paths = entry_paths(&storage).await;
        kept_paths.retain(|path| *path != deleted_path);

        vault.delete("example.com", &deleted.id).await.unwrap();

        assert_eq!(entry_paths(&storage).await, kept_paths);
    }
}

#[tokio::test]
async fn a_deleted_entry_is_not_found_and_is_in_no_list() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault: Vault = Vault::create(storage, &KeyPair::generate(), &KeyPair::generate())
            .await
            .unwrap();
        let deleted = note("deleted");
        let kept = note("kept");
        vault.put(&deleted).await.unwrap();
        vault.put(&kept).await.unwrap();

        vault.delete("example.com", &deleted.id).await.unwrap();

        let got = vault.get("example.com", &deleted.id).await;
        let again = vault.delete("example.com", &deleted.id).await;
        assert!(matches!(got, Err(Error::NotFound)));
        assert!(matches!(again, Err(Error::NotFound)));
        assert_eq!(
            vault.list("example.com").await.unwrap(),
            std::slice::from_ref(&kept)
        );
        assert_eq!(vault.list_all().await.unwrap(), [kept]);
    }
}

/// A passkey keeps its id, the hex of its credential id. So a passkey that the user deleted
/// and adds again comes to the path that its first file had.
#[tokio::test]
async fn a_new_entry_with_the_id_of_a_deleted_one_is_stored() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault: Vault = Vault::create(storage, &KeyPair::generate(), &KeyPair::generate())
            .await
            .unwrap();
        let first = note("the first time");
        vault.put(&first).await.unwrap();
        vault.delete("example.com", &first.id).await.unwrap();

        let mut again = note("the second time");
        again.id = first.id.clone();
        vault.put(&again).await.unwrap();

        let same_id = vault.put(&again).await;
        assert!(matches!(same_id, Err(Error::Exists)));
        assert_eq!(vault.list_all().await.unwrap(), [again]);
    }
}

#[tokio::test]
async fn a_change_of_an_entry_that_another_writer_deleted_is_refused() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let server_key = KeyPair::generate();
        let first: Vault = Vault::create(storage.clone(), &server_key, &KeyPair::generate())
            .await
            .unwrap();
        let second: Vault = Vault::open(storage, &server_key).await.unwrap();
        let entry = note("a note");
        first.put(&entry).await.unwrap();
        let mut changed = second.get("example.com", &entry.id).await.unwrap();

        first.delete("example.com", &entry.id).await.unwrap();
        changed.name = "changed after the delete".to_owned();
        let lost = second.put(&changed).await;

        assert!(matches!(lost, Err(Error::Changed)), "{lost:?}");
        assert_eq!(second.list_all().await.unwrap(), []);
    }
}

/// A newer server can write a kind that this one does not know. This server still deletes it.
#[tokio::test]
async fn an_entry_of_a_kind_that_the_vault_does_not_know_can_be_deleted() {
    #[derive(serde::Serialize, serde::Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    enum Later {
        Future { data: String },
    }

    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let server_key = KeyPair::generate();
        let newer: Vault<Later> = Vault::create(storage.clone(), &server_key, &KeyPair::generate())
            .await
            .unwrap();
        let entry = Entry::new(
            "example.com",
            "alice",
            Later::Future {
                data: "of a later kind".to_owned(),
            },
            NOW,
        );
        newer.put(&entry).await.unwrap();
        let vault: Vault = Vault::open(storage, &server_key).await.unwrap();

        let got = vault.get("example.com", &entry.id).await;
        vault.delete("example.com", &entry.id).await.unwrap();

        assert!(matches!(got, Err(Error::InvalidFile(reason)) if reason.contains("future")));
        assert!(matches!(
            newer.get("example.com", &entry.id).await,
            Err(Error::NotFound)
        ));
    }
}
