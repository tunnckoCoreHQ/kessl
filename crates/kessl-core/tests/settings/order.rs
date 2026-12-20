//! The order of the places that give a value: the flag, the variable, the config file.

use std::path::PathBuf;

use kessl_core::settings::{ConfigFile, Setting, Source};

const FILE: &str = "/vault/config.toml";

fn file() -> ConfigFile {
    ConfigFile::parse(FILE, r#"listen = "of the file""#).unwrap()
}

fn variable(name: &str) -> Option<String> {
    (name == "KESSL_LISTEN").then(|| "of the variable".to_owned())
}

fn no_variable(_: &str) -> Option<String> {
    None
}

#[test]
fn a_value_comes_from_the_flag_then_the_variable_then_the_file() {
    let file = file();
    let listen = Setting::Listen;

    let by_flag = listen
        .first_given(Some("of the flag"), variable, Some(&file))
        .unwrap();
    assert_eq!(
        (by_flag.text.as_str(), &by_flag.source),
        ("of the flag", &Source::Flag)
    );

    let by_variable = listen.first_given(None, variable, Some(&file)).unwrap();
    assert_eq!(by_variable.text, "of the variable");
    assert_eq!(by_variable.source, Source::Variable);

    let by_file = listen.first_given(None, no_variable, Some(&file)).unwrap();
    assert_eq!(by_file.text, "of the file");
    assert_eq!(by_file.source, Source::File(PathBuf::from(FILE)));

    assert_eq!(listen.first_given(None, no_variable, None), None);
    assert_eq!(
        Setting::Store.first_given(None, variable, Some(&file)),
        None
    );
}

#[test]
fn a_variable_that_is_empty_counts_as_not_set() {
    let empty = |_: &str| Some(String::new());

    let by_file = Setting::Listen
        .first_given(None, empty, Some(&file()))
        .unwrap();
    assert_eq!(by_file.text, "of the file");
    assert_eq!(Setting::Listen.first_given(None, empty, None), None);
}

#[test]
fn a_host_with_only_variables_takes_each_setting_from_its_variable() {
    for setting in Setting::ALL {
        let asked = std::cell::RefCell::new(Vec::new());
        let of_the_host = |name: &str| {
            asked.borrow_mut().push(name.to_owned());

            Some("of the host".to_owned())
        };

        let value = setting.first_given(None, of_the_host, None).unwrap();

        assert_eq!(value.text, "of the host");
        assert_eq!(value.source, Source::Variable);
        assert_eq!(*asked.borrow(), [setting.variable()]);
    }
}

#[test]
fn a_value_names_its_place_in_words() {
    let file = file();
    let place = |flag: Option<&str>, variable: fn(&str) -> Option<String>| {
        Setting::Listen
            .first_given(flag, variable, Some(&file))
            .unwrap()
            .place()
    };

    assert_eq!(place(Some("a"), variable), "the flag --listen");
    assert_eq!(place(None, variable), "the variable KESSL_LISTEN");
    assert_eq!(place(None, no_variable), "the file /vault/config.toml");
}

#[test]
fn a_value_that_is_not_what_the_program_needs_gives_an_error_with_its_place() {
    let value = Setting::Listen.first_given(None, variable, None).unwrap();

    let error = value.parse::<std::net::SocketAddr>().unwrap_err();

    assert_eq!(
        error.to_string(),
        "the variable KESSL_LISTEN gives \"of the variable\" for `listen`: invalid socket address syntax"
    );
}
