//! The copy of a vault between two storages.

use crate::common;

use common::{open_with_age, paths, recipient};
use kessl_core::vault::{Copied, Entry, Error, KeyPair, Secret, Storage, Vault, storage_from_url};
use object_store::ObjectStoreExt;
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

/// Two storages, a folder and the memory, and a vault on the first one.
struct Two {
    _folder: TempDir,
    server_key: KeyPair,
    recovery_key: KeyPair,
    ours: Storage,
    theirs: Storage,
    vault: Vault,
}

impl Two {
    async fn new() -> Self {
        let folder = TempDir::new().unwrap();
        let ours = storage_from_url(&format!("file://{}", folder.path().display()), []).unwrap();
        let theirs = storage_from_url("memory:///", []).unwrap();
        let server_key = KeyPair::generate();
        let recovery_key = KeyPair::generate();
        let vault = Vault::create(ours.clone(), &server_key, &recovery_key)
            .await
            .unwrap();

        Self {
            _folder: folder,
            server_key,
            recovery_key,
            ours,
            theirs,
            vault,
        }
    }

    /// The vault on the other storage, after a first copy gave it one.
    async fn theirs(&self) -> Vault {
        Vault::open(self.theirs.clone(), &self.server_key)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn a_storage_with_no_vault_gets_the_vault_and_every_file() {
    let two = Two::new().await;
    let entries = vec![note("the first"), note("the second")];
    for entry in &entries {
        two.vault.put(entry).await.unwrap();
    }
    let deleted = note("deleted");
    two.vault.put(&deleted).await.unwrap();
    two.vault
        .delete("example.com", &deleted.id, NOW)
        .await
        .unwrap();

    let copied = two.vault.copy_with(&two.theirs).await.unwrap();

    let mut our_paths = paths(&two.ours).await;
    let mut their_paths = paths(&two.theirs).await;
    our_paths.sort();
    their_paths.sort();
    assert_eq!(
        copied,
        Copied {
            to_other: 3,
            from_other: 0
        }
    );
    assert_eq!(their_paths, our_paths);
    assert_eq!(
        sorted(two.theirs().await.list_all().await.unwrap()),
        sorted(entries)
    );
    let meta = open_with_age(&two.theirs, "vault/meta.age", &two.recovery_key).await;
    assert_eq!(meta["recipients"][0], recipient(&two.server_key));
}

#[tokio::test]
async fn a_file_that_only_one_storage_holds_goes_to_the_other() {
    let two = Two::new().await;
    two.vault.copy_with(&two.theirs).await.unwrap();
    let theirs = two.theirs().await;
    let of_ours = note("of ours");
    let of_theirs = note("of theirs");
    two.vault.put(&of_ours).await.unwrap();
    theirs.put(&of_theirs).await.unwrap();

    let copied = two.vault.copy_with(&two.theirs).await.unwrap();

    let both = sorted(vec![of_ours, of_theirs]);
    assert_eq!(
        copied,
        Copied {
            to_other: 1,
            from_other: 1
        }
    );
    assert_eq!(sorted(two.vault.list_all().await.unwrap()), both);
    assert_eq!(sorted(theirs.list_all().await.unwrap()), both);
}

#[tokio::test]
async fn of_two_changes_of_one_entry_the_later_one_wins_on_both_storages() {
    let two = Two::new().await;
    let entry = note("a note");
    two.vault.put(&entry).await.unwrap();
    two.vault.copy_with(&two.theirs).await.unwrap();
    let theirs = two.theirs().await;

    let mut earlier = two.vault.get("example.com", &entry.id).await.unwrap();
    earlier.name = "the earlier change".to_owned();
    earlier.updated = NOW + 60;
    two.vault.put(&earlier).await.unwrap();
    let mut later = theirs.get("example.com", &entry.id).await.unwrap();
    later.name = "the later change".to_owned();
    later.updated = NOW + 120;
    theirs.put(&later).await.unwrap();

    let copied = two.vault.copy_with(&two.theirs).await.unwrap();

    assert_eq!(
        copied,
        Copied {
            to_other: 0,
            from_other: 1
        }
    );
    for vault in [&two.vault, &theirs] {
        let got = vault.get("example.com", &entry.id).await.unwrap();
        assert_eq!(got.name, "the later change");
    }
}

#[tokio::test]
async fn a_delete_mark_wins_over_an_older_entry_and_a_newer_entry_wins_over_it() {
    let two = Two::new().await;
    let deleted = note("deleted on our side");
    let added_again = note("added again on their side");
    two.vault.put(&deleted).await.unwrap();
    two.vault.put(&added_again).await.unwrap();
    two.vault.copy_with(&two.theirs).await.unwrap();
    let theirs = two.theirs().await;

    two.vault
        .delete("example.com", &deleted.id, NOW + 60)
        .await
        .unwrap();
    two.vault
        .delete("example.com", &added_again.id, NOW + 60)
        .await
        .unwrap();
    theirs
        .delete("example.com", &added_again.id, NOW + 60)
        .await
        .unwrap();
    let mut again = note("added again on their side");
    again.id = added_again.id.clone();
    again.updated = NOW + 120;
    theirs.put(&again).await.unwrap();

    two.vault.copy_with(&two.theirs).await.unwrap();

    for vault in [&two.vault, &theirs] {
        assert_eq!(vault.list_all().await.unwrap(), [again.clone()]);
        let got = vault.get("example.com", &deleted.id).await;
        assert!(matches!(got, Err(Error::NotFound)));
    }
}

/// The HTTP API never gives the credential of a passkey. The copy moves the file, so the other
/// storage holds the passkey whole.
#[tokio::test]
async fn a_passkey_goes_to_the_other_storage_whole() {
    let two = Two::new().await;
    let secret = Secret::Passkey {
        credential: vec![0xa1, 0x01, 0x02, 0xff],
    };
    let mut passkey = Entry::new("example.com", "alice", secret.clone(), NOW);
    passkey.id = "a1b2c3d4e5f60718".to_owned();
    two.vault.put(&passkey).await.unwrap();

    two.vault.copy_with(&two.theirs).await.unwrap();

    let got = two
        .theirs()
        .await
        .get("example.com", &passkey.id)
        .await
        .unwrap();
    assert_eq!(got.secret, secret);
}

#[tokio::test]
async fn two_storages_that_list_other_recipients_are_refused_until_add_recipient_runs_on_both() {
    let two = Two::new().await;
    let entry = note("a note");
    two.vault.put(&entry).await.unwrap();
    two.vault.copy_with(&two.theirs).await.unwrap();
    let theirs = two.theirs().await;
    let second_key = KeyPair::generate();
    two.vault
        .add_recipient(&second_key.recipient())
        .await
        .unwrap();
    let changed = note("written after the new recipient");
    two.vault.put(&changed).await.unwrap();
    let before = paths(&two.theirs).await;

    let refused = two.vault.copy_with(&two.theirs).await;

    assert!(matches!(
        refused,
        Err(Error::OtherRecipients { ref only_ours, ref only_theirs })
            if *only_ours == [second_key.recipient()] && only_theirs.is_empty()
    ));
    assert_eq!(paths(&two.theirs).await, before);

    theirs.add_recipient(&second_key.recipient()).await.unwrap();
    two.vault.copy_with(&two.theirs).await.unwrap();
    let second: Vault = Vault::open(two.theirs.clone(), &second_key).await.unwrap();
    assert_eq!(
        sorted(second.list_all().await.unwrap()),
        sorted(vec![entry, changed])
    );
}

#[tokio::test]
async fn a_second_copy_moves_nothing() {
    let two = Two::new().await;
    two.vault.put(&note("a note")).await.unwrap();
    two.vault.copy_with(&two.theirs).await.unwrap();

    let again = two.vault.copy_with(&two.theirs).await.unwrap();

    assert_eq!(again, Copied::default());
}

#[tokio::test]
async fn a_storage_with_another_vault_is_refused_and_keeps_its_files() {
    let two = Two::new().await;
    two.vault.put(&note("a note")).await.unwrap();
    let other: Vault = Vault::create(two.theirs.clone(), &two.server_key, &KeyPair::generate())
        .await
        .unwrap();
    other.put(&note("of another vault")).await.unwrap();
    let before = paths(&two.theirs).await;

    let copied = two.vault.copy_with(&two.theirs).await;

    assert!(matches!(copied, Err(Error::OtherVault)));
    assert_eq!(paths(&two.theirs).await, before);
}

#[tokio::test]
async fn a_storage_with_no_slot_for_the_server_key_is_refused() {
    let two = Two::new().await;
    let _: Vault = Vault::create(
        two.theirs.clone(),
        &KeyPair::generate(),
        &KeyPair::generate(),
    )
    .await
    .unwrap();

    let copied = two.vault.copy_with(&two.theirs).await;

    assert!(matches!(copied, Err(Error::NoSlot)));
}

/// A run of `add_recipient` on the other storage stopped halfway: its `meta.age` has the new
/// recipient, and one of its files has no slot for it yet. The copy takes no slot away from the
/// file of this storage, which has one.
#[tokio::test]
async fn a_copy_keeps_the_slots_of_a_file_whose_twin_has_fewer() {
    let two = Two::new().await;
    let entry = note("a note");
    two.vault.put(&entry).await.unwrap();
    two.vault.copy_with(&two.theirs).await.unwrap();
    let path = paths(&two.theirs)
        .await
        .into_iter()
        .find(|path| path.ends_with(&format!("/{}.age", entry.id)))
        .unwrap();
    let without_the_slot = common::read(&two.theirs, &path).await;
    let second_key = KeyPair::generate();
    two.vault
        .add_recipient(&second_key.recipient())
        .await
        .unwrap();
    two.theirs()
        .await
        .add_recipient(&second_key.recipient())
        .await
        .unwrap();
    two.vault.copy_with(&two.theirs).await.unwrap();
    two.theirs
        .put(&path.as_str().into(), without_the_slot.into())
        .await
        .unwrap();

    two.vault.copy_with(&two.theirs).await.unwrap();

    let second: Vault = Vault::open(two.ours.clone(), &second_key).await.unwrap();
    assert_eq!(second.list_all().await.unwrap(), [entry]);
}
