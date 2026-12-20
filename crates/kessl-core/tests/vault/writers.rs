//! Two writers on one storage: a write of one of them is never lost with no error.

use crate::common;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use common::{interrupted, interrupted_after, storages};
use futures_util::future::join_all;
use kessl_core::vault::{
    Algorithm, Entry, Error, KeyPair, Secret, Storage, Vault, storage_from_url,
};
use tempfile::TempDir;

const NOW: u64 = 1766188800;

/// The base32 of `12345678901234567890`, and the codes of its first counters from RFC 4226.
const RFC_4226_KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const RFC_4226_CODES: [&str; 2] = ["755224", "287082"];

fn note(text: &str) -> Entry {
    let secret = Secret::Note {
        text: text.to_owned(),
    };

    Entry::new("example.com", "alice", secret, NOW)
}

fn hotp() -> Entry {
    let secret = Secret::Hotp {
        key: RFC_4226_KEY.to_owned(),
        digits: 6,
        counter: 0,
        algorithm: Algorithm::Sha1,
    };

    Entry::new("example.com", "alice", secret, NOW)
}

async fn open(storage: &Storage, server_key: &KeyPair) -> Vault {
    Vault::open(storage.clone(), server_key).await.unwrap()
}

async fn counter_of(vault: &Vault, entry: &Entry) -> u64 {
    match vault.get(&entry.site, &entry.id).await.unwrap().secret {
        Secret::Hotp { counter, .. } => counter,
        other => panic!("{other:?} is no hotp secret"),
    }
}

#[tokio::test]
async fn a_new_entry_with_the_id_of_a_stored_entry_is_refused() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let server_key = KeyPair::generate();
        let vault: Vault = Vault::create(storage.clone(), &server_key, &KeyPair::generate())
            .await
            .unwrap();
        let stored = note("of the first writer");
        vault.put(&stored).await.unwrap();

        let mut same_id = note("of the second writer");
        same_id.id = stored.id.clone();
        let again = vault.put(&stored).await;
        let second = vault.put(&same_id).await;

        assert!(matches!(again, Err(Error::Exists)));
        assert!(matches!(second, Err(Error::Exists)));
        assert_eq!(vault.list_all().await.unwrap(), [stored]);
    }
}

#[tokio::test]
async fn an_entry_that_another_writer_changed_is_not_written() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let server_key = KeyPair::generate();
        let first: Vault = Vault::create(storage.clone(), &server_key, &KeyPair::generate())
            .await
            .unwrap();
        let second = open(&storage, &server_key).await;
        let new = note("a note");
        first.put(&new).await.unwrap();

        let mut of_first = first.get("example.com", &new.id).await.unwrap();
        let mut of_second = second.get("example.com", &new.id).await.unwrap();
        of_first.name = "of the first writer".to_owned();
        of_second.name = "of the second writer".to_owned();
        first.put(&of_first).await.unwrap();
        let lost = second.put(&of_second).await;
        assert!(matches!(lost, Err(Error::Changed)));
        assert_eq!(second.list_all().await.unwrap(), [of_first.clone()]);

        let mut read_again = second.get("example.com", &new.id).await.unwrap();
        read_again.name = "of the second writer".to_owned();
        second.put(&read_again).await.unwrap();
        let again = first.put(&of_first).await;
        assert!(matches!(again, Err(Error::Changed)));
        assert_eq!(first.list_all().await.unwrap(), [read_again]);
    }
}

/// Another server takes a code of the entry after this server read the counter, and before
/// the new counter of this server is in the storage.
#[tokio::test]
async fn two_servers_that_take_a_code_of_one_hotp_entry_at_once_get_two_codes() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let server_key = KeyPair::generate();
        let _: Vault = Vault::create(storage.clone(), &server_key, &KeyPair::generate())
            .await
            .unwrap();
        let other = Arc::new(open(&storage, &server_key).await);
        let entry = hotp();
        other.put(&entry).await.unwrap();
        let code_of_other = Arc::new(Mutex::new(None));
        let other_takes_a_code = {
            let (other, code, id) = (other.clone(), code_of_other.clone(), entry.id.clone());
            async move {
                let taken = other.code("example.com", &id, NOW + 1).await.unwrap();
                *code.lock().unwrap() = Some(taken);
            }
        };
        let this = open(
            &interrupted(storage.clone(), other_takes_a_code),
            &server_key,
        )
        .await;

        let code_of_this = this.code("example.com", &entry.id, NOW + 2).await.unwrap();

        let code_of_other = code_of_other.lock().unwrap().clone();
        assert_eq!(code_of_other.as_deref(), Some(RFC_4226_CODES[0]));
        assert_eq!(code_of_this, RFC_4226_CODES[1]);
        assert_eq!(counter_of(&other, &entry).await, 2);
    }
}

/// Each vault has a storage of its own on the folder, as each process has. So only the lock
/// of the folder keeps their writes apart.
#[tokio::test]
async fn many_servers_on_one_folder_give_each_code_of_a_hotp_entry_once() {
    const SERVERS: usize = 6;
    const CODES_OF_EACH: usize = 5;

    let folder = TempDir::new().unwrap();
    let url = format!("file://{}", folder.path().display());
    let server_key = KeyPair::generate();
    let first: Vault = Vault::create(
        storage_from_url(&url, []).unwrap(),
        &server_key,
        &KeyPair::generate(),
    )
    .await
    .unwrap();
    let entry = hotp();
    first.put(&entry).await.unwrap();

    let mut servers = Vec::new();
    for _ in 0..SERVERS {
        servers.push(open(&storage_from_url(&url, []).unwrap(), &server_key).await);
    }
    let codes_of = |server: Vault| {
        let id = entry.id.clone();
        async move {
            let mut codes = Vec::new();
            for _ in 0..CODES_OF_EACH {
                codes.push(server.code("example.com", &id, NOW).await.unwrap());
            }

            codes
        }
    };
    let codes: Vec<String> = join_all(servers.into_iter().map(codes_of))
        .await
        .into_iter()
        .flatten()
        .collect();

    let different: HashSet<&String> = codes.iter().collect();
    assert_eq!(codes.len(), SERVERS * CODES_OF_EACH);
    assert_eq!(different.len(), codes.len(), "{codes:?}");
    assert_eq!(
        counter_of(&first, &entry).await,
        (SERVERS * CODES_OF_EACH) as u64
    );
}

/// The command gives a recipient its slots while a server changes an entry. The change of the
/// server stays, and the recipient opens it.
#[tokio::test]
async fn a_change_of_a_server_during_add_recipient_is_not_lost() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let server_key = KeyPair::generate();
        let second_key = KeyPair::generate();
        let _: Vault = Vault::create(storage.clone(), &server_key, &KeyPair::generate())
            .await
            .unwrap();
        let server = Arc::new(open(&storage, &server_key).await);
        let new = note("a note");
        server.put(&new).await.unwrap();
        let server_changes_the_entry = {
            let (server, id) = (server.clone(), new.id.clone());
            async move {
                let mut entry = server.get("example.com", &id).await.unwrap();
                entry.name = "changed during the command".to_owned();
                server.put(&entry).await.unwrap();
            }
        };
        let command = open(
            &interrupted(storage.clone(), server_changes_the_entry),
            &server_key,
        )
        .await;

        command
            .add_recipient(&second_key.recipient())
            .await
            .unwrap();

        let second = open(&storage, &second_key).await;
        let entries = second.list_all().await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "changed during the command");
    }
}

/// The command writes the file of a new entry again for its new list after the first write of
/// the server, and before the server looks at the list again. The server reports no error for
/// the entry that it stored.
#[tokio::test]
async fn a_new_entry_that_add_recipient_writes_again_during_the_put_is_stored_with_no_error() {
    let storage = storage_from_url("memory:///", []).unwrap();
    let server_key = KeyPair::generate();
    let second_key = KeyPair::generate();
    let _: Vault = Vault::create(storage.clone(), &server_key, &KeyPair::generate())
        .await
        .unwrap();
    let command = Arc::new(open(&storage, &server_key).await);
    let second_recipient = second_key.recipient();
    let add_after_the_write = {
        let command = command.clone();
        async move { command.add_recipient(&second_recipient).await.unwrap() }
    };
    let server = open(
        &interrupted_after(storage.clone(), add_after_the_write),
        &server_key,
    )
    .await;
    let entry = note("written during the command");

    server.put(&entry).await.unwrap();

    let second = open(&storage, &second_key).await;
    assert_eq!(second.list_all().await.unwrap(), [entry]);
}
