//! The names of each setting, and the programs that take it.

use kessl_core::settings::{Program, Setting};

#[test]
fn each_setting_has_a_flag_a_variable_and_a_key_from_its_one_name() {
    let names: Vec<(&str, String, String)> = Setting::ALL
        .into_iter()
        .map(|setting| (setting.name(), setting.flag(), setting.variable()))
        .collect();

    let expected = [
        ("vault", "--vault", "KESSL_VAULT"),
        ("dir", "--dir", "KESSL_DIR"),
        ("store", "--store", "KESSL_STORE"),
        ("listen", "--listen", "KESSL_LISTEN"),
        ("lock-after", "--lock-after", "KESSL_LOCK_AFTER"),
        ("pinentry", "--pinentry", "KESSL_PINENTRY"),
        ("server", "--server", "KESSL_SERVER"),
        (
            "client-token-file",
            "--client-token-file",
            "KESSL_CLIENT_TOKEN_FILE",
        ),
        (
            "bridge-token-file",
            "--bridge-token-file",
            "KESSL_BRIDGE_TOKEN_FILE",
        ),
    ]
    .map(|(name, flag, variable)| (name, flag.to_owned(), variable.to_owned()));
    assert_eq!(names, expected);
}

#[test]
fn a_name_finds_its_setting_and_no_other_text_does() {
    for setting in Setting::ALL {
        assert_eq!(Setting::named(setting.name()), Some(setting));
    }

    for text in ["", "Vault", "--vault", "KESSL_VAULT", "client_token_file"] {
        assert_eq!(Setting::named(text), None, "{text:?}");
    }
}

#[test]
fn no_secret_is_a_setting() {
    for secret in ["pin", "passphrase", "token", "client-token", "bridge-token"] {
        assert_eq!(Setting::named(secret), None, "{secret:?}");
    }
}

#[test]
fn each_program_takes_its_own_settings() {
    let of = |program: Program| -> Vec<&str> {
        Setting::ALL
            .into_iter()
            .filter(|setting| setting.programs().contains(&program))
            .map(Setting::name)
            .collect()
    };

    assert_eq!(
        of(Program::Server),
        ["vault", "dir", "store", "listen", "lock-after", "pinentry"]
    );
    assert_eq!(
        of(Program::Bridge),
        ["vault", "dir", "server", "bridge-token-file"]
    );
    assert_eq!(
        of(Program::Client),
        ["vault", "dir", "server", "client-token-file"]
    );
}

#[test]
fn only_the_two_settings_that_find_the_config_file_are_not_in_it() {
    let not_in_file: Vec<&str> = Setting::ALL
        .into_iter()
        .filter(|setting| !setting.in_file())
        .map(Setting::name)
        .collect();

    assert_eq!(not_in_file, ["vault", "dir"]);
}
