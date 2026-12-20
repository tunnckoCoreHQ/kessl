use kessl_core::api::{
    DerivedKey, Generated, ListedEntry, MadeServiceKey, MadeVault, NextCode, OnlyKind, ShownEntry,
    ShownSecret, Status,
};
use kessl_core::vault::{
    Access, Client, ClientAccess, Entry, Paired, PairingCode, Secret, ServiceKey,
};
use serde_json::json;

use crate::requests::every_kind;
use crate::round_trip;

fn entry(secret: Secret) -> Entry {
    let mut entry = Entry::new("example.com", "mail", secret, 1_700_000_000);
    entry.id = "00112233445566778899aabbccddeeff".to_owned();
    entry.updated = 1_700_000_100;

    entry
}

fn client() -> Client {
    Client {
        id: "0011223344556677".to_owned(),
        name: "phone".to_owned(),
        access: ClientAccess::Sign,
        paired: None,
        expires: Some(1_700_000_600),
    }
}

fn service_key() -> ServiceKey {
    ServiceKey {
        id: "00112233445566778899aabbccddeeff".to_owned(),
        name: "ci".to_owned(),
        access: Access::Read,
        created: 1_700_000_000,
    }
}

#[test]
fn the_status_gives_the_time_of_the_idle_lock_only_when_there_is_one() {
    round_trip(
        Status {
            locked: true,
            locks_at: None,
        },
        json!({"locked": true}),
    );
    round_trip(
        Status {
            locked: false,
            locks_at: None,
        },
        json!({"locked": false}),
    );
    round_trip(
        Status {
            locked: false,
            locks_at: Some(1_700_000_600),
        },
        json!({"locked": false, "locks_at": 1_700_000_600}),
    );
}

#[test]
fn a_listed_entry_has_the_kind_of_its_secret_and_no_secret() {
    for (secret, json) in every_kind() {
        let listed = ListedEntry::of(&entry(secret));

        round_trip(
            listed,
            json!({
                "id": "00112233445566778899aabbccddeeff",
                "site": "example.com",
                "name": "mail",
                "kind": json["kind"],
                "created": 1_700_000_000,
                "updated": 1_700_000_100,
            }),
        );
    }
}

#[test]
fn a_shown_entry_has_its_secret_or_the_kind_passkey_alone() {
    let shown_secrets = every_kind()
        .into_iter()
        .filter(|(secret, _)| !matches!(secret, Secret::Passkey { .. }))
        .map(|(secret, json)| (ShownSecret::Secret(secret), json))
        .chain([(
            ShownSecret::Passkey(OnlyKind::Passkey),
            json!({"kind": "passkey"}),
        )]);

    for (secret, json) in shown_secrets {
        let shown = ShownEntry {
            id: "00112233445566778899aabbccddeeff".to_owned(),
            site: "example.com".to_owned(),
            name: "mail".to_owned(),
            created: 1_700_000_000,
            updated: 1_700_000_100,
            secret,
        };

        round_trip(
            shown,
            json!({
                "id": "00112233445566778899aabbccddeeff",
                "site": "example.com",
                "name": "mail",
                "created": 1_700_000_000,
                "updated": 1_700_000_100,
                "secret": json,
            }),
        );
    }
}

#[test]
fn a_code_a_derived_key_and_a_generated_value_are_one_field_each() {
    round_trip(
        NextCode {
            code: "755224".to_owned(),
        },
        json!({"code": "755224"}),
    );
    round_trip(
        DerivedKey {
            key: "00ff".to_owned(),
        },
        json!({"key": "00ff"}),
    );
    round_trip(
        Generated {
            value: "correct-horse".to_owned(),
        },
        json!({"value": "correct-horse"}),
    );
}

#[test]
fn a_client_gives_null_for_the_time_that_it_does_not_have() {
    round_trip(
        client(),
        json!({"id": "0011223344556677", "name": "phone", "access": "sign", "paired": null, "expires": 1_700_000_600}),
    );
    round_trip(
        Client {
            access: ClientAccess::Full,
            paired: Some(1_700_000_000),
            expires: None,
            ..client()
        },
        json!({"id": "0011223344556677", "name": "phone", "access": "full", "paired": 1_700_000_000, "expires": null}),
    );
}

#[test]
fn a_pairing_code_and_a_pairing_add_one_field_to_the_client() {
    round_trip(
        PairingCode {
            client: client(),
            code: "0011223344556677abcdef".to_owned(),
        },
        json!({"id": "0011223344556677", "name": "phone", "access": "sign", "paired": null, "expires": 1_700_000_600, "code": "0011223344556677abcdef"}),
    );
    round_trip(
        Paired {
            client: Client {
                paired: Some(1_700_000_000),
                expires: None,
                ..client()
            },
            token: "0011223344556677abcdef".to_owned(),
        },
        json!({"id": "0011223344556677", "name": "phone", "access": "sign", "paired": 1_700_000_000, "expires": null, "token": "0011223344556677abcdef"}),
    );
}

#[test]
fn a_service_key_is_listed_without_its_key_and_made_with_it() {
    let listed = json!({"id": "00112233445566778899aabbccddeeff", "name": "ci", "access": "read", "created": 1_700_000_000});
    round_trip(service_key(), listed.clone());

    let mut made = listed;
    made["key"] = json!("AGE-SECRET-KEY-PQ-1");
    round_trip(
        MadeServiceKey {
            service_key: service_key(),
            key: "AGE-SECRET-KEY-PQ-1".to_owned(),
        },
        made,
    );
}

#[test]
fn a_new_vault_of_a_worker_gives_its_keys_and_a_pairing_url() {
    round_trip(
        MadeVault {
            server_key: "AGE-SECRET-KEY-PQ-1".to_owned(),
            recovery_key: "AGE-SECRET-KEY-PQ-2".to_owned(),
            pairing_url: "https://kessl.example.com/#0011".to_owned(),
        },
        json!({
            "server_key": "AGE-SECRET-KEY-PQ-1",
            "recovery_key": "AGE-SECRET-KEY-PQ-2",
            "pairing_url": "https://kessl.example.com/#0011",
        }),
    );
}

#[test]
fn an_access_shows_as_its_json() {
    for access in [ClientAccess::Full, ClientAccess::Sign] {
        assert_eq!(json!(access.to_string()), json!(access));
    }
    for access in [Access::Read, Access::Write] {
        assert_eq!(json!(access.to_string()), json!(access));
    }
}
