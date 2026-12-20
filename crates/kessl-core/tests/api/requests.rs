use kessl_core::api::{
    ClientAccess, Derivation, NewClient, NewEntry, NewServiceKey, Pair, Replacement, Unlock,
};
use kessl_core::vault::{Access, Algorithm, CharacterSet, Recipe, Secret};
use serde_json::{Value, json};

use crate::round_trip;

/// One secret of each kind, and its JSON.
pub fn every_kind() -> Vec<(Secret, Value)> {
    vec![
        (
            Secret::Note {
                text: "a note".to_owned(),
            },
            json!({"kind": "note", "text": "a note"}),
        ),
        (
            Secret::ApiKey {
                key: "sk-one".to_owned(),
            },
            json!({"kind": "api_key", "key": "sk-one"}),
        ),
        (
            Secret::Password {
                username: Some("alice".to_owned()),
                password: "hunter2".to_owned(),
            },
            json!({"kind": "password", "username": "alice", "password": "hunter2"}),
        ),
        (
            Secret::Password {
                username: None,
                password: "hunter2".to_owned(),
            },
            json!({"kind": "password", "password": "hunter2"}),
        ),
        (
            Secret::Totp {
                key: "JBSWY3DPEHPK3PXP".to_owned(),
                digits: 8,
                period: 60,
                algorithm: Algorithm::Sha256,
            },
            json!({"kind": "totp", "key": "JBSWY3DPEHPK3PXP", "digits": 8, "period": 60, "algorithm": "sha256"}),
        ),
        (
            Secret::Hotp {
                key: "JBSWY3DPEHPK3PXP".to_owned(),
                digits: 6,
                counter: 5,
                algorithm: Algorithm::Sha512,
            },
            json!({"kind": "hotp", "key": "JBSWY3DPEHPK3PXP", "digits": 6, "counter": 5, "algorithm": "sha512"}),
        ),
        (
            Secret::Passkey {
                credential: vec![0xa1, 0x01, 0x02, 0xff],
            },
            json!({"kind": "passkey", "credential": "oQEC/w=="}),
        ),
        (
            Secret::Seed { seed: [0; 32] },
            json!({"kind": "seed", "seed": format!("{}=", "A".repeat(43))}),
        ),
    ]
}

#[test]
fn an_unlock_sends_the_pin_or_nothing() {
    round_trip(
        Unlock {
            pin: Some("1234".to_owned()),
        },
        json!({"pin": "1234"}),
    );
    round_trip(Unlock { pin: None }, json!({}));
}

#[test]
fn a_pairing_sends_a_code_or_the_name_and_the_access() {
    round_trip(
        Pair::Code {
            code: "0011223344556677abcdef".to_owned(),
        },
        json!({"code": "0011223344556677abcdef"}),
    );
    round_trip(
        Pair::Here {
            name: "kessl-bridge".to_owned(),
            access: ClientAccess::Sign,
        },
        json!({"name": "kessl-bridge", "access": "sign"}),
    );
}

#[test]
fn a_new_client_sends_its_name_and_its_access() {
    round_trip(
        NewClient {
            name: "phone".to_owned(),
            access: ClientAccess::Full,
        },
        json!({"name": "phone", "access": "full"}),
    );
}

#[test]
fn a_new_entry_and_a_replacement_send_a_secret_of_every_kind() {
    for (secret, json) in every_kind() {
        round_trip(
            NewEntry {
                site: "example.com".to_owned(),
                name: "mail".to_owned(),
                secret: secret.clone(),
            },
            json!({"site": "example.com", "name": "mail", "secret": json}),
        );
        round_trip(
            Replacement {
                name: "mail".to_owned(),
                secret,
            },
            json!({"name": "mail", "secret": json}),
        );
    }
}

#[test]
fn a_secret_that_a_client_passes_on_as_json_goes_as_it_came() {
    let secret = json!({"kind": "note", "text": "a note"});

    round_trip(
        NewEntry {
            site: "example.com".to_owned(),
            name: "mail".to_owned(),
            secret: secret.clone(),
        },
        json!({"site": "example.com", "name": "mail", "secret": secret}),
    );
    round_trip(
        Replacement {
            name: "mail".to_owned(),
            secret: json!({"kind": "unknown"}),
        },
        json!({"name": "mail", "secret": {"kind": "unknown"}}),
    );
}

#[test]
fn a_derivation_sends_its_context_and_its_length() {
    round_trip(
        Derivation {
            context: "ssh".to_owned(),
            length: 32,
        },
        json!({"context": "ssh", "length": 32}),
    );
}

#[test]
fn a_recipe_of_every_kind_goes_as_the_body_of_generate() {
    let cases = [
        (
            Recipe::Characters {
                length: 20,
                sets: [CharacterSet::Digits, CharacterSet::Lowercase].into(),
            },
            json!({"recipe": "characters", "length": 20, "sets": ["lowercase", "digits"]}),
        ),
        (
            Recipe::Pronounceable { length: 12 },
            json!({"recipe": "pronounceable", "length": 12}),
        ),
        (
            Recipe::Mask {
                mask: "?u?l?l-?d?d".to_owned(),
            },
            json!({"recipe": "mask", "mask": "?u?l?l-?d?d"}),
        ),
        (
            Recipe::Phrase {
                words: 6,
                separator: "-".to_owned(),
            },
            json!({"recipe": "phrase", "words": 6, "separator": "-"}),
        ),
        (
            Recipe::Bip39 { words: 12 },
            json!({"recipe": "bip39", "words": 12}),
        ),
        (Recipe::Uuid, json!({"recipe": "uuid"})),
    ];

    for (recipe, json) in cases {
        round_trip(recipe, json);
    }
}

#[test]
fn a_new_service_key_sends_the_pin_only_when_it_has_one() {
    round_trip(
        NewServiceKey {
            name: "ci".to_owned(),
            access: Access::Write,
            pin: None,
        },
        json!({"name": "ci", "access": "write"}),
    );
    round_trip(
        NewServiceKey {
            name: "ci".to_owned(),
            access: Access::Read,
            pin: Some("1234".to_owned()),
        },
        json!({"name": "ci", "access": "read", "pin": "1234"}),
    );
}
