//! The two recipients of a vault: its server key and its recovery key.

use crate::common;

use common::{paths, recipient, storages, without_tags};
use kessl_core::vault::{Entry, Error, KeyPair, Secret, Vault, replace_server_key};
use tempfile::TempDir;

const NOW: u64 = 1766188800;

fn note(text: &str) -> Entry {
    let secret = Secret::Note {
        text: text.to_owned(),
    };

    Entry::new("example.com", "alice", secret, NOW)
}

#[test]
fn the_recipient_of_a_key_pair_is_its_public_text_of_age() {
    let key_pair = KeyPair::generate();

    assert!(key_pair.recipient().starts_with("age1pq1"));
    assert_eq!(key_pair.recipient(), recipient(&key_pair));
}

/// The server of the vault still runs when `rotate` gives the vault a new server key. It changes
/// no file, so it leaves none that the new server key cannot open.
#[tokio::test]
async fn a_vault_whose_server_key_lost_its_slot_changes_no_file() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let old_key = KeyPair::generate();
        let new_key = KeyPair::generate();
        let running: Vault = Vault::create(storage.clone(), &old_key, &KeyPair::generate())
            .await
            .unwrap();
        let stored = note("before the new server key");
        running.put(&stored).await.unwrap();
        let mut changed = running.get("example.com", &stored.id).await.unwrap();
        replace_server_key(&storage, &old_key, &new_key)
            .await
            .unwrap();
        let mut before = paths(&storage).await;

        let added = running.put(&note("after the new server key")).await;
        changed.name = "bob".to_owned();
        let changed = running.put(&changed).await;
        let deleted = running.delete("example.com", &stored.id).await;

        let mut after = paths(&storage).await;
        before.sort();
        after.sort();
        assert!(matches!(added, Err(Error::NoSlot)), "{added:?}");
        assert!(matches!(changed, Err(Error::NoSlot)), "{changed:?}");
        assert!(matches!(deleted, Err(Error::NoSlot)), "{deleted:?}");
        assert_eq!(after, before);
        let vault: Vault = Vault::open(storage, &new_key).await.unwrap();
        assert_eq!(vault.list_all().await.unwrap(), [stored]);
    }
}

#[tokio::test]
async fn a_storage_that_gives_no_tag_takes_a_new_entry() {
    let storage = without_tags(kessl_core::vault::storage_from_url("memory:///", []).unwrap());
    let vault: Vault = Vault::create(storage, &KeyPair::generate(), &KeyPair::generate())
        .await
        .unwrap();
    let entry = note("a note");

    vault.put(&entry).await.unwrap();

    assert_eq!(vault.list_all().await.unwrap(), [entry]);
}
