//! A delete leaves a mark at the path of the entry.

use crate::common;

use common::{open_with_age, paths, storages};
use kessl_core::vault::{Entry, Error, KeyPair, Secret, Storage, Vault};
use serde_json::json;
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
async fn a_deleted_entry_leaves_a_mark_with_its_site_its_id_and_the_time_of_the_delete() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let recovery_key = KeyPair::generate();
        let vault: Vault = Vault::create(storage.clone(), &KeyPair::generate(), &recovery_key)
            .await
            .unwrap();
        let entry = note("a note");
        vault.put(&entry).await.unwrap();
        let entry_path = entry_paths(&storage).await.remove(0);

        vault
            .delete("example.com", &entry.id, NOW + 60)
            .await
            .unwrap();

        let mark = open_with_age(&storage, &entry_path, &recovery_key).await;
        assert_eq!(entry_paths(&storage).await, [entry_path]);
        assert_eq!(
            mark,
            json!({"version": 1, "id": entry.id, "site": "example.com", "deleted": NOW + 60})
        );
    }
}

#[tokio::test]
async fn a_marked_entry_is_not_found_and_is_in_no_list() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault: Vault = Vault::create(storage, &KeyPair::generate(), &KeyPair::generate())
            .await
            .unwrap();
        let deleted = note("deleted");
        let kept = note("kept");
        vault.put(&deleted).await.unwrap();
        vault.put(&kept).await.unwrap();

        vault.delete("example.com", &deleted.id, NOW).await.unwrap();

        let got = vault.get("example.com", &deleted.id).await;
        let again = vault.delete("example.com", &deleted.id, NOW).await;
        assert!(matches!(got, Err(Error::NotFound)));
        assert!(matches!(again, Err(Error::NotFound)));
        assert_eq!(
            vault.list("example.com").await.unwrap(),
            std::slice::from_ref(&kept)
        );
        assert_eq!(vault.list_all().await.unwrap(), [kept]);
    }
}

/// A passkey keeps its id, the hex of its credential id. So a passkey that the owner deleted
/// and adds again comes to the path of its mark.
#[tokio::test]
async fn a_new_entry_with_the_id_of_a_deleted_one_takes_the_place_of_its_mark() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault: Vault = Vault::create(storage, &KeyPair::generate(), &KeyPair::generate())
            .await
            .unwrap();
        let first = note("the first time");
        vault.put(&first).await.unwrap();
        vault.delete("example.com", &first.id, NOW).await.unwrap();

        let mut again = note("the second time");
        again.id = first.id.clone();
        again.updated = NOW + 60;
        vault.put(&again).await.unwrap();

        let same_id = vault.put(&again).await;
        assert!(matches!(same_id, Err(Error::Exists)));
        assert_eq!(vault.list_all().await.unwrap(), [again]);
    }
}

#[tokio::test]
async fn a_delete_reads_again_an_entry_that_another_writer_changed() {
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

        first.delete("example.com", &entry.id, NOW).await.unwrap();
        changed.name = "changed after the delete".to_owned();
        let lost = second.put(&changed).await;

        assert!(matches!(lost, Err(Error::Changed)));
        assert_eq!(second.list_all().await.unwrap(), []);
    }
}

/// A server with a clock that is ahead wrote the entry. The mark still counts as the later one.
#[tokio::test]
async fn a_mark_is_never_older_than_the_entry_that_it_deletes() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let recovery_key = KeyPair::generate();
        let vault: Vault = Vault::create(storage.clone(), &KeyPair::generate(), &recovery_key)
            .await
            .unwrap();
        let mut ahead = note("written by a clock that is ahead");
        ahead.updated = NOW + 300;
        vault.put(&ahead).await.unwrap();
        let entry_path = entry_paths(&storage).await.remove(0);

        vault.delete("example.com", &ahead.id, NOW).await.unwrap();

        let mark = open_with_age(&storage, &entry_path, &recovery_key).await;
        assert_eq!(mark["deleted"], NOW + 300);
    }
}

#[tokio::test]
async fn an_entry_that_takes_the_place_of_a_mark_is_later_than_the_mark() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault: Vault = Vault::create(storage, &KeyPair::generate(), &KeyPair::generate())
            .await
            .unwrap();
        let first = note("the first time");
        vault.put(&first).await.unwrap();
        vault
            .delete("example.com", &first.id, NOW + 300)
            .await
            .unwrap();

        let mut again = note("added again by a clock that is behind");
        again.id = first.id.clone();
        vault.put(&again).await.unwrap();

        let stored = vault.get("example.com", &first.id).await.unwrap();
        assert_eq!(stored.updated, NOW + 301);
        assert_eq!(stored.name, again.name);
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
        vault.delete("example.com", &entry.id, NOW).await.unwrap();

        assert!(matches!(got, Err(Error::InvalidFile(reason)) if reason.contains("future")));
        assert!(matches!(
            newer.get("example.com", &entry.id).await,
            Err(Error::NotFound)
        ));
    }
}
