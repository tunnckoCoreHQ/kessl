use crate::common;

use common::{secret_of_every_kind, storages};
use kessl_core::vault::{Algorithm, Entry, Error, KeyPair, Secret, Storage, Vault};
use tempfile::TempDir;

const NOW: u64 = 1766188800;

/// The keys of the test vectors of RFC 6238: the ASCII digits `1234567890`
/// again and again, as 20, 32, and 64 bytes, in base32.
const KEY_SHA1: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const KEY_SHA256: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
const KEY_SHA512: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";

async fn new_vault(storage: &Storage) -> Vault {
    Vault::create(storage.clone(), &KeyPair::generate(), &KeyPair::generate())
        .await
        .unwrap()
}

async fn put(vault: &Vault, secret: Secret) -> Entry {
    let entry = Entry::new("example.com", "alice", secret, NOW);
    vault.put(&entry).await.unwrap();

    entry
}

fn totp(key: &str, algorithm: Algorithm) -> Secret {
    Secret::Totp {
        key: key.to_owned(),
        digits: 8,
        period: 30,
        algorithm,
    }
}

/// The test vectors of RFC 6238, appendix B.
#[tokio::test]
async fn a_totp_entry_gives_the_code_of_the_time() {
    let folder = TempDir::new().unwrap();
    let vectors = [
        (KEY_SHA1, Algorithm::Sha1, 59, "94287082"),
        (KEY_SHA256, Algorithm::Sha256, 59, "46119246"),
        (KEY_SHA512, Algorithm::Sha512, 59, "90693936"),
        (KEY_SHA1, Algorithm::Sha1, 1111111109, "07081804"),
        (KEY_SHA256, Algorithm::Sha256, 1111111109, "68084774"),
        (KEY_SHA512, Algorithm::Sha512, 1111111109, "25091201"),
        (KEY_SHA1, Algorithm::Sha1, 1111111111, "14050471"),
        (KEY_SHA256, Algorithm::Sha256, 1111111111, "67062674"),
        (KEY_SHA512, Algorithm::Sha512, 1111111111, "99943326"),
        (KEY_SHA1, Algorithm::Sha1, 1234567890, "89005924"),
        (KEY_SHA256, Algorithm::Sha256, 1234567890, "91819424"),
        (KEY_SHA512, Algorithm::Sha512, 1234567890, "93441116"),
        (KEY_SHA1, Algorithm::Sha1, 2000000000, "69279037"),
        (KEY_SHA256, Algorithm::Sha256, 2000000000, "90698825"),
        (KEY_SHA512, Algorithm::Sha512, 2000000000, "38618901"),
        (KEY_SHA1, Algorithm::Sha1, 20000000000, "65353130"),
        (KEY_SHA256, Algorithm::Sha256, 20000000000, "77737706"),
        (KEY_SHA512, Algorithm::Sha512, 20000000000, "47863826"),
    ];

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;

        for (key, algorithm, time, expected) in vectors {
            let entry = put(&vault, totp(key, algorithm)).await;

            let code = vault.code("example.com", &entry.id, time).await.unwrap();

            assert_eq!(code, expected, "{algorithm:?} at {time}");
        }
    }
}

/// With a period of 60 seconds, the time 119 is in the time step 1, as the
/// time 59 is with a period of 30 seconds. So the code is that of RFC 6238.
#[tokio::test]
async fn a_totp_code_lasts_for_the_period_of_the_entry() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;
        let secret = Secret::Totp {
            key: KEY_SHA1.to_owned(),
            digits: 8,
            period: 60,
            algorithm: Algorithm::Sha1,
        };
        let entry = put(&vault, secret).await;

        let first = vault.code("example.com", &entry.id, 60).await.unwrap();
        let last = vault.code("example.com", &entry.id, 119).await.unwrap();
        let next = vault.code("example.com", &entry.id, 120).await.unwrap();

        assert_eq!(first, "94287082");
        assert_eq!(last, "94287082");
        assert_ne!(next, "94287082");
    }
}

/// The 6 digits of a code are the last 6 of its 8 digits in RFC 6238.
#[tokio::test]
async fn a_totp_code_has_the_digits_of_the_entry() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;
        let secret = Secret::Totp {
            key: KEY_SHA1.to_owned(),
            digits: 6,
            period: 30,
            algorithm: Algorithm::Sha1,
        };
        let entry = put(&vault, secret).await;

        let code = vault
            .code("example.com", &entry.id, 1111111109)
            .await
            .unwrap();

        assert_eq!(code, "081804");
    }
}

#[tokio::test]
async fn a_totp_code_changes_nothing_in_the_vault() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;
        let entry = put(&vault, totp(KEY_SHA1, Algorithm::Sha1)).await;

        vault
            .code("example.com", &entry.id, NOW + 60)
            .await
            .unwrap();

        assert_eq!(vault.get("example.com", &entry.id).await.unwrap(), entry);
    }
}

/// The test vectors of RFC 4226, appendix D.
#[tokio::test]
async fn a_hotp_entry_gives_the_next_code_and_stores_the_new_counter() {
    let folder = TempDir::new().unwrap();
    let codes = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
        "520489",
    ];

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;
        let secret = Secret::Hotp {
            key: KEY_SHA1.to_owned(),
            digits: 6,
            counter: 0,
            algorithm: Algorithm::Sha1,
        };
        let entry = put(&vault, secret).await;

        for (count, expected) in codes.into_iter().enumerate() {
            let code = vault
                .code("example.com", &entry.id, NOW + 60)
                .await
                .unwrap();

            assert_eq!(code, expected, "count {count}");
        }

        let stored = vault.get("example.com", &entry.id).await.unwrap();
        let expected_secret = Secret::Hotp {
            key: KEY_SHA1.to_owned(),
            digits: 6,
            counter: 10,
            algorithm: Algorithm::Sha1,
        };
        assert_eq!(stored.secret, expected_secret);
        assert_eq!((stored.created, stored.updated), (NOW, NOW + 60));
    }
}

/// A TOTP code is the HOTP code of its time step. So the code of the counter 1
/// with SHA-256 is the code of the time 59 in RFC 6238.
#[tokio::test]
async fn a_hotp_code_has_the_algorithm_and_the_digits_of_the_entry() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;
        let secret = Secret::Hotp {
            key: KEY_SHA256.to_owned(),
            digits: 8,
            counter: 1,
            algorithm: Algorithm::Sha256,
        };
        let entry = put(&vault, secret).await;

        let code = vault.code("example.com", &entry.id, NOW).await.unwrap();

        assert_eq!(code, "46119246");
    }
}

#[tokio::test]
async fn a_key_in_lowercase_with_spaces_and_padding_gives_the_same_code() {
    let folder = TempDir::new().unwrap();
    let keys = [
        "gezdgnbvgy3tqojqgezdgnbvgy3tqojqgezdgnbvgy3tqojqgeza",
        "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ GEZA",
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====",
    ];

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;

        for key in keys {
            let entry = put(&vault, totp(key, Algorithm::Sha256)).await;

            let code = vault.code("example.com", &entry.id, 59).await.unwrap();

            assert_eq!(code, "46119246", "{key}");
        }
    }
}

#[tokio::test]
async fn a_code_of_an_entry_that_cannot_give_one_is_refused() {
    let folder = TempDir::new().unwrap();
    let hotp = |digits| Secret::Hotp {
        key: KEY_SHA1.to_owned(),
        digits,
        counter: 0,
        algorithm: Algorithm::Sha1,
    };
    let secrets = [
        totp("not base32!", Algorithm::Sha1),
        totp("", Algorithm::Sha1),
        hotp(5),
        hotp(9),
        Secret::Totp {
            key: KEY_SHA1.to_owned(),
            digits: 6,
            period: 0,
            algorithm: Algorithm::Sha1,
        },
    ];

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;

        for secret in secrets.clone() {
            let entry = put(&vault, secret).await;

            let code = vault.code("example.com", &entry.id, NOW).await;

            assert!(
                matches!(code, Err(Error::InvalidSecret(_))),
                "{:?}",
                entry.secret
            );
            assert_eq!(vault.get("example.com", &entry.id).await.unwrap(), entry);
        }
    }
}

#[tokio::test]
async fn a_code_is_for_a_totp_or_a_hotp_entry_only() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;

        for secret in secret_of_every_kind() {
            let gives_a_code = matches!(secret, Secret::Totp { .. } | Secret::Hotp { .. });
            let entry = put(&vault, secret).await;

            let code = vault.code("example.com", &entry.id, NOW).await;

            match gives_a_code {
                true => assert!(code.is_ok(), "{:?}", entry.secret),
                false => assert!(matches!(code, Err(Error::WrongKind)), "{:?}", entry.secret),
            }
        }
    }
}

/// The derived keys come from OpenSSL, with the seed of 32 bytes `07`:
/// `openssl kdf -keylen 32 -kdfopt digest:SHA2-256 -kdfopt hexkey:0707…07
/// -kdfopt info:ssh-key HKDF`, and the same with `-keylen 64` and `info:disk`.
#[tokio::test]
async fn a_seed_entry_gives_a_derived_key_for_a_context() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;
        let entry = put(&vault, Secret::Seed { seed: [7; 32] }).await;
        let id = entry.id.as_str();

        let key = vault
            .derive_key("example.com", id, "ssh-key", 32)
            .await
            .unwrap();
        let same = vault
            .derive_key("example.com", id, "ssh-key", 32)
            .await
            .unwrap();
        let long = vault
            .derive_key("example.com", id, "ssh-key", 64)
            .await
            .unwrap();
        let other = vault
            .derive_key("example.com", id, "disk", 32)
            .await
            .unwrap();

        assert_eq!(
            hex::encode(&key),
            "1b101b61db8eded2e82b41f1923601b9cc71b92f4e5d1bcb5ae7ea035b099f14"
        );
        assert_eq!(same, key);
        assert_eq!(
            hex::encode(long),
            "1b101b61db8eded2e82b41f1923601b9cc71b92f4e5d1bcb5ae7ea035b099f14c2a34e1ba9a1553a09222130016157147ad56feb283e29e28051c84edf18cd49"
        );
        assert_eq!(
            hex::encode(other),
            "ed8e682fe22944774547a32b4fdfab4f0411c1ded177f858951f9cef7dae443b"
        );
    }
}

#[tokio::test]
async fn a_derived_key_is_for_a_seed_entry_only() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;

        for secret in secret_of_every_kind() {
            let is_seed = matches!(secret, Secret::Seed { .. });
            let entry = put(&vault, secret).await;

            let key = vault
                .derive_key("example.com", &entry.id, "ssh-key", 32)
                .await;

            match is_seed {
                true => assert!(key.is_ok()),
                false => assert!(matches!(key, Err(Error::WrongKind)), "{:?}", entry.secret),
            }
        }
    }
}

/// HKDF with SHA-256 gives 255 blocks of 32 bytes at most.
#[tokio::test]
async fn a_derived_key_has_8160_bytes_at_most() {
    let folder = TempDir::new().unwrap();

    for storage in storages(&folder) {
        let vault = new_vault(&storage).await;
        let entry = put(&vault, Secret::Seed { seed: [7; 32] }).await;
        let id = entry.id.as_str();

        let longest = vault.derive_key("example.com", id, "ssh-key", 8160).await;
        let too_long = vault.derive_key("example.com", id, "ssh-key", 8161).await;
        let huge = vault
            .derive_key("example.com", id, "ssh-key", usize::MAX)
            .await;

        assert_eq!(longest.unwrap().len(), 8160);
        assert!(matches!(too_long, Err(Error::InvalidLength)));
        assert!(matches!(huge, Err(Error::InvalidLength)));
    }
}
