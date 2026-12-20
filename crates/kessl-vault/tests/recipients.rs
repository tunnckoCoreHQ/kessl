mod common;

use std::sync::Arc;

use common::{
    interrupted, open_with_age, paths, recipient, secret_of_every_kind, storages, without_tags,
};
use kessl_vault::{Entry, Error, KeyPair, Secret, Storage, Vault};
use serde_json::json;
use tempfile::TempDir;

const NOW: u64 = 1766188800;

fn note(text: &str) -> Entry {
    let secret = Secret::Note {
        text: text.to_owned(),
    };

    Entry::new("example.com", "alice", secret, NOW)
}

fn sorted(mut entries: Vec<Entry>) -> Vec<Entry> {
    entries.sort_by(|a, b| a.id.cmp(&b.id));
    entries
}

async fn open(storage: &Storage, server_key: &KeyPair) -> Vault {
    Vault::open(storage.clone(), server_key).await.unwrap()
}

#[test]
fn the_recipient_of_a_key_pair_is_its_public_text_of_age() {
    let key_pair = KeyPair::generate();

    assert!(key_pair.recipient().starts_with("age1pq1"));
    assert_eq!(key_pair.recipient(), recipient(&key_pair));
}

#[tokio::test]
async fn a_second_server_key_opens_every_entry_after_it_gets_a_slot() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let first_key = KeyPair::generate();
        let second_key = KeyPair::generate();
        let first: Vault = Vault::create(storage.clone(), &first_key, &KeyPair::generate())
            .await
            .unwrap();
        let entries: Vec<Entry> = secret_of_every_kind()
            .into_iter()
            .map(|secret| Entry::new("example.com", "alice", secret, NOW))
            .collect();
        for entry in &entries {
            first.put(entry).await.unwrap();
        }
        let no_slot: Result<Vault, Error> = Vault::open(storage.clone(), &second_key).await;
        assert!(matches!(no_slot, Err(Error::NoSlot)));

        first.add_recipient(&second_key.recipient()).await.unwrap();

        let second = open(&storage, &second_key).await;
        assert_eq!(
            sorted(second.list_all().await.unwrap()),
            sorted(entries.clone())
        );
        assert_eq!(sorted(first.list_all().await.unwrap()), sorted(entries));
    }
}

#[tokio::test]
async fn the_first_server_key_and_the_recovery_key_keep_their_slots() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let first_key = KeyPair::generate();
        let recovery_key = KeyPair::generate();
        let second_key = KeyPair::generate();
        let first: Vault = Vault::create(storage.clone(), &first_key, &recovery_key)
            .await
            .unwrap();
        let entry = note("a note");
        first.put(&entry).await.unwrap();

        first.add_recipient(&second_key.recipient()).await.unwrap();

        for path in paths(&storage).await {
            for key_pair in [&first_key, &recovery_key, &second_key] {
                let opened = open_with_age(&storage, &path, key_pair).await;
                assert_eq!(opened["version"], 1, "{path}");
            }
        }
        let meta = open_with_age(&storage, "vault/meta.age", &recovery_key).await;
        assert_eq!(
            meta["recipients"],
            json!([
                recipient(&first_key),
                recipient(&recovery_key),
                recipient(&second_key)
            ])
        );
    }
}

#[tokio::test]
async fn a_recipient_that_has_a_slot_is_in_the_list_once() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let first_key = KeyPair::generate();
        let second_key = KeyPair::generate();
        let first: Vault = Vault::create(storage.clone(), &first_key, &KeyPair::generate())
            .await
            .unwrap();
        let entry = note("a note");
        first.put(&entry).await.unwrap();

        first.add_recipient(&second_key.recipient()).await.unwrap();
        first.add_recipient(&second_key.recipient()).await.unwrap();

        let meta = open_with_age(&storage, "vault/meta.age", &first_key).await;
        let second = open(&storage, &second_key).await;
        assert_eq!(meta["recipients"].as_array().unwrap().len(), 3);
        assert_eq!(second.list_all().await.unwrap(), [entry]);
    }
}

#[tokio::test]
async fn a_text_that_is_no_recipient_is_refused_and_changes_no_file() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let first_key = KeyPair::generate();
        let first: Vault = Vault::create(storage.clone(), &first_key, &KeyPair::generate())
            .await
            .unwrap();
        let before = common::read(&storage, "vault/meta.age").await;

        for text in ["", "age1pq1notarecipient", &KeyPair::generate().to_text()] {
            let added = first.add_recipient(text).await;

            assert!(matches!(added, Err(Error::InvalidRecipient)), "{text:?}");
        }
        assert_eq!(common::read(&storage, "vault/meta.age").await, before);
    }
}

/// The server of the first vault runs while a command gives the second server key its slot.
/// The server does not start again, and the second server key opens what it writes then.
#[tokio::test]
async fn a_vault_that_is_open_writes_for_a_recipient_that_got_its_slot_later() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let first_key = KeyPair::generate();
        let second_key = KeyPair::generate();
        let running: Vault = Vault::create(storage.clone(), &first_key, &KeyPair::generate())
            .await
            .unwrap();
        let before = note("written before the slot");
        running.put(&before).await.unwrap();

        let command = open(&storage, &first_key).await;
        command
            .add_recipient(&second_key.recipient())
            .await
            .unwrap();
        let after = note("written after the slot");
        running.put(&after).await.unwrap();
        let mut changed = before.clone();
        changed.name = "bob".to_owned();
        running.put(&changed).await.unwrap();

        let second = open(&storage, &second_key).await;
        assert_eq!(
            sorted(second.list_all().await.unwrap()),
            sorted(vec![changed, after])
        );
    }
}

/// The command writes the new list of recipients after the server looked at the list, and
/// before the file of the server is in the storage. The command lists the files before that
/// file is there, so only the server can write it again.
#[tokio::test]
async fn a_recipient_that_gets_its_slot_during_a_write_still_opens_the_entry() {
    let storage = kessl_vault::storage_from_url("memory:///", []).unwrap();
    let first_key = KeyPair::generate();
    let second_key = KeyPair::generate();
    let _: Vault = Vault::create(storage.clone(), &first_key, &KeyPair::generate())
        .await
        .unwrap();
    let command = Arc::new(open(&storage, &first_key).await);
    let second_recipient = second_key.recipient();
    let add_during_the_write = {
        let command = command.clone();
        async move { command.add_recipient(&second_recipient).await.unwrap() }
    };
    let running = open(
        &interrupted(storage.clone(), add_during_the_write),
        &first_key,
    )
    .await;
    let entry = note("written during the add");

    running.put(&entry).await.unwrap();

    let second = open(&storage, &second_key).await;
    assert_eq!(second.list_all().await.unwrap(), [entry]);
}

#[tokio::test]
async fn a_storage_that_gives_no_tag_takes_a_write_and_a_new_recipient() {
    let storage = without_tags(kessl_vault::storage_from_url("memory:///", []).unwrap());
    let first_key = KeyPair::generate();
    let second_key = KeyPair::generate();
    let first: Vault = Vault::create(storage.clone(), &first_key, &KeyPair::generate())
        .await
        .unwrap();
    let entry = note("a note");

    first.put(&entry).await.unwrap();
    first.add_recipient(&second_key.recipient()).await.unwrap();

    let second = open(&storage, &second_key).await;
    assert_eq!(second.list_all().await.unwrap(), [entry]);
}
