use crate::common;

use std::io::Write;

use common::{
    meta_recipients, open_with_age, paths, read, recipient, secret_of_every_kind, storages,
};
use kessl_core::vault::{Entry, Error, KeyPair, Secret, Storage, Vault};
use object_store::{ObjectStoreExt, path::Path};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tempfile::TempDir;

const NOW: u64 = 1766188800;

fn password(site: &str, name: &str) -> Entry {
    let secret = Secret::Password {
        username: Some(name.to_owned()),
        password: "correct horse".to_owned(),
    };

    Entry::new(site, name, secret, NOW)
}

async fn new_vault(storage: &Storage) -> Vault {
    Vault::create(storage.clone(), &KeyPair::generate(), &KeyPair::generate())
        .await
        .unwrap()
}

fn sorted(mut entries: Vec<Entry>) -> Vec<Entry> {
    entries.sort_by(|a, b| a.id.cmp(&b.id));
    entries
}

#[test]
fn a_new_entry_has_a_random_id_and_the_time_of_its_maker() {
    let entry = password("example.com", "alice");
    let other = password("example.com", "alice");

    let is_lowercase_hex = entry
        .id
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    assert_eq!(entry.id.len(), 64);
    assert!(is_lowercase_hex);
    assert_ne!(entry.id, other.id);
    assert_eq!((entry.created, entry.updated), (NOW, NOW));
}

#[tokio::test]
async fn an_entry_that_is_put_is_got_back() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;
        let entry = password("example.com", "alice");

        vault.put(&entry).await.unwrap();
        let got = vault.get("example.com", &entry.id).await.unwrap();

        assert_eq!(got, entry);
    }
}

#[tokio::test]
async fn a_vault_that_is_opened_again_gets_the_entries_back() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let server_key = KeyPair::generate();
        let first: Vault = Vault::create(storage.clone(), &server_key, &KeyPair::generate())
            .await
            .unwrap();
        let entry = password("example.com", "alice");
        first.put(&entry).await.unwrap();

        let second: Vault = Vault::open(storage, &server_key).await.unwrap();
        let got = second.get("example.com", &entry.id).await.unwrap();

        assert_eq!(got, entry);
    }
}

#[tokio::test]
async fn a_put_of_an_entry_that_the_vault_gave_replaces_that_entry() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;
        let new = password("example.com", "alice");
        vault.put(&new).await.unwrap();

        let mut entry = vault.get("example.com", &new.id).await.unwrap();
        entry.name = "alice at work".to_owned();
        entry.updated = NOW + 60;
        vault.put(&entry).await.unwrap();

        assert_eq!(vault.list("example.com").await.unwrap(), [entry]);
    }
}

#[tokio::test]
async fn a_list_of_one_site_has_the_entries_of_that_site_only() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;
        let alice = password("example.com", "alice");
        let bob = password("example.com", "bob");
        let carol = password("bank.example", "carol");
        for entry in [&alice, &bob, &carol] {
            vault.put(entry).await.unwrap();
        }

        let listed = vault.list("example.com").await.unwrap();
        let listed_for_no_entry = vault.list("nothing.example").await.unwrap();

        assert_eq!(sorted(listed), sorted(vec![alice, bob]));
        assert_eq!(listed_for_no_entry, []);
    }
}

#[tokio::test]
async fn a_list_of_all_sites_has_every_entry() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;
        assert_eq!(vault.list_all().await.unwrap(), []);
        let alice = password("example.com", "alice");
        let bob = password("example.com", "bob");
        let carol = password("bank.example", "carol");
        for entry in [&alice, &bob, &carol] {
            vault.put(entry).await.unwrap();
        }

        let listed = vault.list_all().await.unwrap();

        assert_eq!(sorted(listed), sorted(vec![alice, bob, carol]));
    }
}

#[tokio::test]
async fn a_deleted_entry_is_gone() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;
        let alice = password("example.com", "alice");
        let bob = password("example.com", "bob");
        vault.put(&alice).await.unwrap();
        vault.put(&bob).await.unwrap();

        vault.delete("example.com", &alice.id).await.unwrap();

        let got = vault.get("example.com", &alice.id).await;
        assert!(matches!(got, Err(Error::NotFound)));
        assert_eq!(vault.list_all().await.unwrap(), [bob]);
    }
}

#[tokio::test]
async fn an_entry_that_is_not_there_is_not_found() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;
        let entry = password("example.com", "alice");
        vault.put(&entry).await.unwrap();
        let other_id = "00112233445566778899aabbccddeeff";

        let got = vault.get("example.com", other_id).await;
        let got_at_other_site = vault.get("bank.example", &entry.id).await;
        let deleted = vault.delete("example.com", other_id).await;

        assert!(matches!(got, Err(Error::NotFound)));
        assert!(matches!(got_at_other_site, Err(Error::NotFound)));
        assert!(matches!(deleted, Err(Error::NotFound)));
    }
}

#[tokio::test]
async fn an_id_that_is_not_lowercase_hex_is_refused() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;

        for id in ["", "../meta", "9F2C", "9f2c.age", "nine"] {
            let mut entry = password("example.com", "alice");
            entry.id = id.to_owned();

            let put = vault.put(&entry).await;
            let got = vault.get("example.com", id).await;
            let deleted = vault.delete("example.com", id).await;

            assert!(matches!(put, Err(Error::InvalidId)), "put {id:?}");
            assert!(matches!(got, Err(Error::InvalidId)), "get {id:?}");
            assert!(matches!(deleted, Err(Error::InvalidId)), "delete {id:?}");
        }
        assert_eq!(paths(&storage).await, ["vault/meta.age"]);
    }
}

#[tokio::test]
async fn an_id_of_any_length_is_taken_so_a_passkey_can_use_its_credential_id() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;
        let credential_id = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let secret = Secret::Passkey {
            credential: vec![1, 2, 3],
        };
        let mut entry = Entry::new("example.com", "alice", secret, NOW);
        entry.id = credential_id.to_owned();

        vault.put(&entry).await.unwrap();
        let got = vault.get("example.com", credential_id).await.unwrap();

        assert_eq!(got, entry);
    }
}

/// kessl gave each entry but a passkey an id of 16 bytes before every new id got 32.
#[tokio::test]
async fn an_entry_with_an_old_id_of_16_bytes_keeps_it_and_keeps_working() {
    let folder = TempDir::new().unwrap();
    let old_id = "00112233445566778899aabbccddeeff";

    for storage in storages(&folder) {
        let server_key = KeyPair::generate();
        let meta = json!({
            "version": 1,
            "site_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "recipients": meta_recipients(&server_key, &KeyPair::generate()),
        });
        let old_path = format!("vault/dfe19801778cf28adc36ff6ee17020a3/{old_id}.age");
        let old_file = json!({
            "version": 1,
            "id": old_id,
            "site": "example.com",
            "name": "alice",
            "created": NOW,
            "updated": NOW,
            "secret": { "kind": "password", "username": "alice", "password": "correct horse" }
        });
        write_with_age(&storage, "vault/meta.age", &server_key, &meta).await;
        write_with_age(&storage, &old_path, &server_key, &old_file).await;
        let vault: Vault = Vault::open(storage.clone(), &server_key).await.unwrap();

        let mut entry = vault.get("example.com", old_id).await.unwrap();
        entry.name = "alice at work".to_owned();
        vault.put(&entry).await.unwrap();

        assert_eq!(entry.id, old_id);
        assert_eq!(vault.list_all().await.unwrap(), [entry]);
        assert_eq!(
            sorted_paths(&storage).await,
            [old_path.as_str(), "vault/meta.age"]
        );

        vault.delete("example.com", old_id).await.unwrap();
        assert_eq!(vault.list_all().await.unwrap(), []);
    }
}

/// The site key is the bytes 0 to 31. The site hash of `example.com` comes
/// from OpenSSL: `printf example.com | openssl dgst -sha256 -mac HMAC -macopt
/// hexkey:000102…1f`, and then the first 16 bytes.
#[tokio::test]
async fn an_entry_file_is_in_the_folder_of_its_site_hash() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let server_key = KeyPair::generate();
        let meta = json!({
            "version": 1,
            "site_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "recipients": meta_recipients(&server_key, &KeyPair::generate()),
        });
        write_with_age(&storage, "vault/meta.age", &server_key, &meta).await;
        let vault: Vault = Vault::open(storage.clone(), &server_key).await.unwrap();
        let entry = password("example.com", "alice");

        vault.put(&entry).await.unwrap();

        let entry_path = format!("vault/dfe19801778cf28adc36ff6ee17020a3/{}.age", entry.id);
        assert_eq!(
            sorted_paths(&storage).await,
            [entry_path, "vault/meta.age".to_owned()]
        );
    }
}

#[tokio::test]
async fn an_entry_file_opens_with_the_recovery_key_alone_through_plain_age() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let recovery_key = KeyPair::generate();
        let vault: Vault = Vault::create(storage.clone(), &KeyPair::generate(), &recovery_key)
            .await
            .unwrap();
        let entry = password("example.com", "alice");
        vault.put(&entry).await.unwrap();
        let entry_path = entry_paths(&storage).await.remove(0);

        let file = read(&storage, &entry_path).await;
        let opened = open_with_age(&storage, &entry_path, &recovery_key).await;

        assert!(file.starts_with(b"age-encryption.org/v1\n"));
        assert_eq!(
            opened,
            json!({
                "version": 1,
                "id": entry.id,
                "site": "example.com",
                "name": "alice",
                "created": 1766188800,
                "updated": 1766188800,
                "secret": { "kind": "password", "username": "alice", "password": "correct horse" }
            })
        );
    }
}

#[tokio::test]
async fn every_file_has_a_slot_for_the_server_key_and_one_for_the_recovery_key() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let server_key = KeyPair::generate();
        let recovery_key = KeyPair::generate();
        let meta = json!({
            "version": 1,
            "site_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "recipients": meta_recipients(&server_key, &recovery_key),
        });
        write_with_age(&storage, "vault/meta.age", &server_key, &meta).await;
        let vault: Vault = Vault::open(storage.clone(), &server_key).await.unwrap();
        vault.put(&password("example.com", "alice")).await.unwrap();
        let entry_path = entry_paths(&storage).await.remove(0);

        for key_pair in [&server_key, &recovery_key] {
            let opened = open_with_age(&storage, &entry_path, key_pair).await;

            assert_eq!(opened["name"], "alice");
        }
    }
}

#[tokio::test]
async fn the_storage_shows_no_site_name() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;
        vault.put(&password("example.com", "alice")).await.unwrap();
        vault.put(&password("bank.example", "carol")).await.unwrap();

        for path in paths(&storage).await {
            let file = read(&storage, &path).await;

            for hidden in ["example.com", "bank.example", "alice", "carol"] {
                let is_in_file = file
                    .windows(hidden.len())
                    .any(|window| window == hidden.as_bytes());
                assert!(!path.contains(hidden), "{path} shows {hidden}");
                assert!(!is_in_file, "the file {path} shows {hidden}");
            }
        }
    }
}

#[tokio::test]
async fn the_folder_of_a_vault_shows_no_site_name() {
    let folder = TempDir::new().unwrap();
    let [storage, _] = storages(&folder);
    let vault = new_vault(&storage).await;
    vault.put(&password("example.com", "alice")).await.unwrap();

    let site_folders: Vec<String> = std::fs::read_dir(folder.path().join("vault"))
        .unwrap()
        .map(|item| item.unwrap().file_name().into_string().unwrap())
        .filter(|name| name != "meta.age")
        .collect();

    let [site_folder] = site_folders.as_slice() else {
        panic!("one site has one folder, not {site_folders:?}");
    };
    let is_lowercase_hex = site_folder
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    assert_eq!(site_folder.len(), 32);
    assert!(is_lowercase_hex);
}

#[tokio::test]
async fn a_file_that_is_moved_to_the_folder_of_another_site_is_refused() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;
        let ours = password("example.com", "alice");
        let theirs = password("bank.example", "alice");
        vault.put(&ours).await.unwrap();
        vault.put(&theirs).await.unwrap();

        let entry_paths = entry_paths(&storage).await;
        let from = entry_paths
            .iter()
            .find(|path| path.contains(&theirs.id))
            .unwrap();
        let to = entry_paths
            .iter()
            .find(|path| path.contains(&ours.id))
            .unwrap()
            .replace(&ours.id, &theirs.id);
        storage
            .copy(&Path::from(from.as_str()), &Path::from(to.as_str()))
            .await
            .unwrap();

        let got = vault.get("example.com", &theirs.id).await;
        let listed = vault.list("example.com").await;

        assert!(matches!(got, Err(Error::InvalidFile(_))));
        assert!(matches!(listed, Err(Error::InvalidFile(_))));
    }
}

#[tokio::test]
async fn every_kind_goes_the_same_way_through_the_storage() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;
        let entries: Vec<Entry> = secret_of_every_kind()
            .into_iter()
            .map(|secret| Entry::new("example.com", "alice", secret, NOW))
            .collect();

        for entry in &entries {
            vault.put(entry).await.unwrap();
        }

        for entry in &entries {
            assert_eq!(&vault.get("example.com", &entry.id).await.unwrap(), entry);
        }
        assert_eq!(
            sorted(vault.list("example.com").await.unwrap()),
            sorted(entries.clone())
        );
        assert_eq!(
            sorted(vault.list_all().await.unwrap()),
            sorted(entries.clone())
        );

        for entry in &entries {
            vault.delete("example.com", &entry.id).await.unwrap();
        }
        assert_eq!(vault.list_all().await.unwrap(), []);
    }
}

#[tokio::test]
async fn the_secret_of_every_kind_has_the_json_of_the_contract() {
    let folder = TempDir::new().unwrap();
    let expected = [
        json!({ "kind": "note", "text": "the spare key is under the mat" }),
        json!({ "kind": "api_key", "key": "sk-live-123" }),
        json!({ "kind": "password", "username": "alice", "password": "correct horse" }),
        json!({
            "kind": "totp",
            "key": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            "digits": 6,
            "period": 30,
            "algorithm": "sha1"
        }),
        json!({
            "kind": "hotp",
            "key": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            "digits": 6,
            "counter": 0,
            "algorithm": "sha1"
        }),
        json!({ "kind": "passkey", "credential": "oQEC/w==" }),
        json!({ "kind": "seed", "seed": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=" }),
    ];

    for storage in storages(&folder) {
        let recovery_key = KeyPair::generate();
        let vault: Vault = Vault::create(storage.clone(), &KeyPair::generate(), &recovery_key)
            .await
            .unwrap();

        for (secret, expected) in secret_of_every_kind().into_iter().zip(&expected) {
            let entry = Entry::new("example.com", "alice", secret, NOW);
            vault.put(&entry).await.unwrap();
            let entry_path = entry_paths(&storage)
                .await
                .into_iter()
                .find(|path| path.ends_with(&format!("/{}.age", entry.id)))
                .unwrap();

            let opened = open_with_age(&storage, &entry_path, &recovery_key).await;

            assert_eq!(&opened["secret"], expected);
            vault.delete("example.com", &entry.id).await.unwrap();
        }
    }
}

#[tokio::test]
async fn a_password_needs_no_username() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let recovery_key = KeyPair::generate();
        let vault: Vault = Vault::create(storage.clone(), &KeyPair::generate(), &recovery_key)
            .await
            .unwrap();
        let secret = Secret::Password {
            username: None,
            password: "correct horse".to_owned(),
        };
        let entry = Entry::new("example.com", "the wifi", secret, NOW);

        vault.put(&entry).await.unwrap();

        let entry_path = entry_paths(&storage).await.remove(0);
        let opened = open_with_age(&storage, &entry_path, &recovery_key).await;
        assert_eq!(
            opened["secret"],
            json!({ "kind": "password", "password": "correct horse" })
        );
        assert_eq!(vault.get("example.com", &entry.id).await.unwrap(), entry);
    }
}

#[tokio::test]
async fn a_file_of_a_version_that_the_vault_does_not_know_is_refused() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let server_key = KeyPair::generate();
        let meta = |version: u32| {
            json!({
                "version": version,
                "site_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
                "recipients": meta_recipients(&server_key, &KeyPair::generate()),
            })
        };

        write_with_age(&storage, "vault/meta.age", &server_key, &meta(2)).await;
        let opened: Result<Vault, Error> = Vault::open(storage.clone(), &server_key).await;
        assert!(matches!(opened, Err(Error::InvalidFile(_))));

        write_with_age(&storage, "vault/meta.age", &server_key, &meta(1)).await;
        let vault: Vault = Vault::open(storage.clone(), &server_key).await.unwrap();
        let entry = password("example.com", "alice");
        vault.put(&entry).await.unwrap();
        let entry_path = entry_paths(&storage).await.remove(0);
        let mut newer = open_with_age(&storage, &entry_path, &server_key).await;
        newer["version"] = json!(2);
        write_with_age(&storage, &entry_path, &server_key, &newer).await;

        let got = vault.get("example.com", &entry.id).await;

        assert!(matches!(got, Err(Error::InvalidFile(_))));
    }
}

/// A kind that the vault does not have. The storage code takes it as it is.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum FutureSecret {
    Card { number: String, code: u16 },
}

#[tokio::test]
async fn a_new_kind_needs_no_change_in_the_storage_code() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let recovery_key = KeyPair::generate();
        let vault: Vault<FutureSecret> =
            Vault::create(storage.clone(), &KeyPair::generate(), &recovery_key)
                .await
                .unwrap();
        let secret = FutureSecret::Card {
            number: "4242 4242 4242 4242".to_owned(),
            code: 123,
        };
        let entry = Entry::new("shop.example", "the blue card", secret, NOW);

        vault.put(&entry).await.unwrap();

        let entry_path = entry_paths(&storage).await.remove(0);
        let opened = open_with_age(&storage, &entry_path, &recovery_key).await;
        assert_eq!(
            opened["secret"],
            json!({ "kind": "card", "number": "4242 4242 4242 4242", "code": 123 })
        );
        let entries = std::slice::from_ref(&entry);
        assert_eq!(vault.get("shop.example", &entry.id).await.unwrap(), entry);
        assert_eq!(vault.list("shop.example").await.unwrap(), entries);
        assert_eq!(vault.list_all().await.unwrap(), entries);

        vault.delete("shop.example", &entry.id).await.unwrap();
        assert_eq!(vault.list_all().await.unwrap(), []);
    }
}

async fn sorted_paths(storage: &Storage) -> Vec<String> {
    let mut paths = paths(storage).await;
    paths.sort();
    paths
}

async fn entry_paths(storage: &Storage) -> Vec<String> {
    let mut paths = paths(storage).await;
    paths.retain(|path| path != "vault/meta.age");
    paths
}

/// Writes a file to the storage through plain `age`, the way another writer
/// of the format does.
async fn write_with_age(
    storage: &Storage,
    path: &str,
    key_pair: &KeyPair,
    content: &serde_json::Value,
) {
    let recipient: age::pq::Recipient = recipient(key_pair).parse().unwrap();
    let encryptor = age::Encryptor::with_recipients(std::iter::once(&recipient as _)).unwrap();

    let mut file = Vec::new();
    let mut writer = encryptor.wrap_output(&mut file).unwrap();
    writer.write_all(content.to_string().as_bytes()).unwrap();
    writer.finish().unwrap();

    storage.put(&Path::from(path), file.into()).await.unwrap();
}
