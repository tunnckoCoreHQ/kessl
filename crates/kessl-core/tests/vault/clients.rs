use crate::common;

use common::{paths, read};
use kessl_core::vault::{Client, ClientAccess, Clients, Error, Storage, storage_from_url};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const NOW: u64 = 1_766_188_800;

/// The seconds that a pairing code works.
const TEN_MINUTES: u64 = 600;

/// The clients of a storage in the memory of the process, and that storage.
fn clients_in_memory() -> (Clients, Storage) {
    let storage = storage_from_url("memory:///", []).unwrap();

    (Clients::new(storage.clone()), storage)
}

/// Every file of the storage, as JSON.
async fn files(storage: &Storage) -> Vec<Value> {
    let mut files = Vec::new();
    for path in paths(storage).await {
        files.push(serde_json::from_slice(&read(storage, &path).await).unwrap());
    }

    files
}

fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|byte| b"0123456789abcdef".contains(&byte))
}

#[tokio::test]
async fn a_pairing_code_pairs_one_client_once_and_the_storage_keeps_no_code_and_no_token() {
    let (clients, storage) = clients_in_memory();
    let laptop = clients
        .pair_here("laptop", ClientAccess::Full, NOW)
        .await
        .unwrap();

    let made = clients
        .pairing_code("phone", ClientAccess::Sign, NOW)
        .await
        .unwrap();
    let id = made.client.id.clone();
    assert!(is_hex(&id, 16), "{id}");
    assert!(
        is_hex(&made.code, 48) && made.code.starts_with(&id),
        "{made:?}"
    );
    let waiting = Client {
        id: id.clone(),
        name: "phone".to_owned(),
        access: ClientAccess::Sign,
        paired: None,
        expires: Some(NOW + TEN_MINUTES),
    };
    assert_eq!(made.client, waiting);
    assert_eq!(
        clients.list(NOW).await.unwrap(),
        [laptop.client.clone(), waiting.clone()]
    );

    let paired = clients.pair(&made.code, NOW + 60).await.unwrap();
    let token = paired.token.as_str();
    assert!(is_hex(token, 80) && token.starts_with(&id), "{token}");
    let phone = Client {
        paired: Some(NOW + 60),
        expires: None,
        ..waiting
    };
    assert_eq!(paired.client, phone);
    assert_eq!(
        clients.access_of(token).await.unwrap(),
        Some(ClientAccess::Sign)
    );

    let again = clients.pair(&made.code, NOW + 60).await;
    assert!(
        matches!(again, Err(Error::WrongCode)),
        "a pairing code works once"
    );
    assert_eq!(
        clients.list(NOW + 60).await.unwrap(),
        [laptop.client, phone]
    );

    let files = files(&storage).await;
    let file_of_the_phone = json!({
        "version": 1,
        "name": "phone",
        "access": "sign",
        "token_hash": hex::encode(Sha256::digest(token)),
        "paired": NOW + 60,
    });
    assert_eq!(files.len(), 2);
    assert!(files.contains(&file_of_the_phone), "{files:?}");
    for file in files {
        let text = file.to_string();
        assert!(
            !text.contains(token) && !text.contains(&made.code),
            "{text}"
        );
    }
}

#[tokio::test]
async fn a_pairing_code_ends_after_ten_minutes() {
    let (clients, storage) = clients_in_memory();
    clients
        .pair_here("laptop", ClientAccess::Full, NOW)
        .await
        .unwrap();

    let late = clients
        .pairing_code("phone", ClientAccess::Full, NOW)
        .await
        .unwrap();
    let ended = clients.pair(&late.code, NOW + TEN_MINUTES).await;
    assert!(matches!(ended, Err(Error::WrongCode)));
    assert_eq!(clients.list(NOW + TEN_MINUTES).await.unwrap().len(), 1);

    let in_time = clients
        .pairing_code("phone", ClientAccess::Full, NOW + TEN_MINUTES)
        .await
        .unwrap();
    assert_eq!(
        paths(&storage).await.len(),
        2,
        "a new pairing code removes the file of the one that ended"
    );
    let paired = clients
        .pair(&in_time.code, NOW + 2 * TEN_MINUTES - 1)
        .await
        .unwrap();
    assert_eq!(paired.client.name, "phone");
}

#[tokio::test]
async fn a_wrong_pairing_code_pairs_no_client() {
    let (clients, _) = clients_in_memory();
    let laptop = clients
        .pair_here("laptop", ClientAccess::Full, NOW)
        .await
        .unwrap();
    let made = clients
        .pairing_code("phone", ClientAccess::Full, NOW)
        .await
        .unwrap();
    let code = made.code.as_str();
    let other_secret = format!("{}{}", &code[..16], "0".repeat(32));

    for wrong in [
        "",
        "ä",
        "no-pairing-code",
        "../../vault/meta.age",
        &code[..47],
        &"0".repeat(48),
        other_secret.as_str(),
        laptop.token.as_str(),
    ] {
        let paired = clients.pair(wrong, NOW).await;
        assert!(matches!(paired, Err(Error::WrongCode)), "{wrong:?}");
    }

    let paired = clients.pair(code, NOW).await.unwrap();
    assert_eq!(
        paired.client.id, made.client.id,
        "a wrong code ends no pairing code"
    );
}

#[tokio::test]
async fn a_client_name_has_from_1_to_64_characters_and_no_control_character() {
    let (clients, storage) = clients_in_memory();
    let longest = "ä".repeat(64);
    let too_long = "a".repeat(65);

    for name in ["", "a\nb", "a\u{1b}[2J", too_long.as_str()] {
        let made = clients.pairing_code(name, ClientAccess::Full, NOW).await;
        assert!(matches!(made, Err(Error::InvalidClientName)), "{name:?}");
        let paired = clients.pair_here(name, ClientAccess::Full, NOW).await;
        assert!(matches!(paired, Err(Error::InvalidClientName)), "{name:?}");
    }
    assert_eq!(paths(&storage).await, Vec::<String>::new());

    for name in ["my phone", "laptop", longest.as_str()] {
        let made = clients
            .pairing_code(name, ClientAccess::Sign, NOW)
            .await
            .unwrap();
        assert_eq!(made.client.name, name);
    }
}
