//! The config file: its keys, its values, and what it refuses.

use std::path::Path;

use kessl_core::settings::{ConfigFile, Setting};

const FILE: &str = "/vault/config.toml";

fn refused(text: &str) -> String {
    ConfigFile::parse(FILE, text).unwrap_err().to_string()
}

#[test]
fn the_keys_are_the_names_of_the_settings() {
    let text = r#"
        # The settings of the vault `default`.
        store = "s3://bucket/folder"
        listen = "127.0.0.1:7400"
        server = "http://127.0.0.1:7400"
        client-token-file = "/run/client.token"
        bridge-token-file = "/run/bridge.token"
    "#;

    let file = ConfigFile::parse(FILE, text).unwrap();

    assert_eq!(file.path(), Path::new(FILE));
    assert_eq!(file.get(Setting::Store), Some("s3://bucket/folder"));
    assert_eq!(file.get(Setting::Listen), Some("127.0.0.1:7400"));
    assert_eq!(file.get(Setting::Server), Some("http://127.0.0.1:7400"));
    assert_eq!(
        file.get(Setting::ClientTokenFile),
        Some("/run/client.token")
    );
    assert_eq!(
        file.get(Setting::BridgeTokenFile),
        Some("/run/bridge.token")
    );
}

#[test]
fn an_empty_file_gives_no_setting() {
    let file = ConfigFile::parse(FILE, "").unwrap();

    for setting in Setting::ALL {
        assert_eq!(file.get(setting), None);
    }
}

#[test]
fn a_number_and_a_switch_are_the_text_of_a_setting() {
    let file = ConfigFile::parse(FILE, "listen = 7400\nstore = true\nserver = 1.5").unwrap();

    assert_eq!(file.get(Setting::Listen), Some("7400"));
    assert_eq!(file.get(Setting::Store), Some("true"));
    assert_eq!(file.get(Setting::Server), Some("1.5"));
}

#[test]
fn a_key_that_is_no_setting_is_refused() {
    for key in ["lsiten", "Listen", "client_token_file", "pin", "token"] {
        let reason = refused(&format!("{key} = \"a value\""));

        assert!(reason.starts_with(FILE), "{reason}");
        assert!(
            reason.contains(&format!("`{key}` is no setting")),
            "{reason}"
        );
        assert!(
            reason.ends_with(
                "The file takes: store, listen, lock-after, pinentry, server, client-token-file, bridge-token-file"
            ),
            "{reason}"
        );
        assert!(!reason.contains("a value"), "{reason}");
    }
}

#[test]
fn the_two_settings_that_find_the_file_are_refused_as_keys() {
    let vault = refused(r#"vault = "work""#);
    assert!(vault.contains("`vault` finds this file"), "{vault}");
    assert!(vault.contains("--vault or KESSL_VAULT"), "{vault}");

    let dir = refused(r#"dir = "/own""#);
    assert!(dir.contains("`dir` finds this file"), "{dir}");
    assert!(dir.contains("--dir or KESSL_DIR"), "{dir}");
}

#[test]
fn a_table_a_list_and_a_date_are_refused_as_values() {
    for (value, kind) in [
        ("[server]\naddress = \"a\"", "a table"),
        ("listen = [\"a\", \"b\"]", "a list"),
        ("listen = 2026-12-20", "a date"),
    ] {
        let reason = refused(value);

        assert!(reason.contains(&format!("is {kind}.")), "{reason}");
    }
}

#[test]
fn a_text_that_is_no_toml_is_refused_with_the_path_of_the_file() {
    let reason = refused("listen = ");

    assert!(reason.starts_with("/vault/config.toml: "), "{reason}");
}
