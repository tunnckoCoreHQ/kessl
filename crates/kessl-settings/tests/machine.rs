//! The settings of a program on a Linux machine, with temp folders in the place of the machine.

use std::fs;
use std::path::{Path, PathBuf};

use kessl_settings::{Environment, Error, Machine, Program, Setting, Source, Value};
use tempfile::TempDir;

/// The folders of one test: an XDG config home, an XDG data home, and a current folder.
struct Home {
    folder: TempDir,
}

impl Home {
    fn new() -> Self {
        Self {
            folder: tempfile::tempdir().unwrap(),
        }
    }

    fn path(&self, below: &str) -> PathBuf {
        self.folder.path().join(below)
    }

    /// The folder of a vault under the config home, made when it is not there.
    fn dir(&self, vault: &str) -> PathBuf {
        let dir = self.path("config/kessl").join(vault);
        fs::create_dir_all(&dir).unwrap();

        dir
    }

    /// The two XDG variables and the runtime folder of this home, and more variables.
    fn environment(&self, variables: &[(&str, &str)]) -> Environment {
        let config = self.path("config");
        let data = self.path("data");
        let runtime = self.path("runtime");
        let xdg = [
            ("XDG_CONFIG_HOME", config.to_str().unwrap()),
            ("XDG_DATA_HOME", data.to_str().unwrap()),
            ("XDG_RUNTIME_DIR", runtime.to_str().unwrap()),
        ];

        environment(&[&xdg, variables].concat(), Some(&self.path("current")))
    }

    fn load(&self, program: Program, variables: &[(&str, &str)]) -> Machine {
        Machine::load(program, [], self.environment(variables)).unwrap()
    }
}

fn environment(variables: &[(&str, &str)], current_dir: Option<&Path>) -> Environment {
    Environment {
        variables: variables
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
        current_dir: current_dir.map(Path::to_owned),
    }
}

fn text_of(machine: &Machine, setting: Setting) -> String {
    machine.get(setting).unwrap().text
}

#[test]
fn with_nothing_given_every_setting_has_its_default_under_the_xdg_folders() {
    let home = Home::new();
    let machine = home.load(Program::Server, &[]);
    let dir = home.path("config/kessl/default");

    let every: Vec<Value> = Setting::ALL
        .into_iter()
        .filter(|setting| *setting != Setting::Listen)
        .map(|setting| machine.get(setting).unwrap())
        .collect();

    let texts: Vec<(&str, &str)> = every
        .iter()
        .map(|value| (value.setting.name(), value.text.as_str()))
        .collect();
    let store = format!("file://{}", home.path("data/kessl/default").display());
    let client_token_file = dir.join("client.token");
    let bridge_token_file = dir.join("bridge.token");
    let socket = home.path("runtime/kessl/default.sock");
    assert_eq!(
        texts,
        [
            ("vault", "default"),
            ("dir", dir.to_str().unwrap()),
            ("store", store.as_str()),
            ("lock-after", "10m"),
            ("pinentry", "pinentry"),
            ("server", socket.to_str().unwrap()),
            ("client-token-file", client_token_file.to_str().unwrap()),
            ("bridge-token-file", bridge_token_file.to_str().unwrap()),
        ]
    );
    assert!(every.iter().all(|value| value.source == Source::Default));
    let listen = machine.get(Setting::Listen).unwrap_err();
    assert!(matches!(listen, Error::OnlySocket), "{listen}");
}

#[test]
fn an_xdg_variable_that_is_not_set_or_is_empty_gives_the_folder_under_home() {
    for xdg in [&[][..], &[("XDG_CONFIG_HOME", ""), ("XDG_DATA_HOME", "")]] {
        let variables = [xdg, &[("HOME", "/home/alice")]].concat();
        let machine = Machine::load(Program::Server, [], environment(&variables, None)).unwrap();

        assert_eq!(
            text_of(&machine, Setting::Dir),
            "/home/alice/.config/kessl/default"
        );
        assert_eq!(
            text_of(&machine, Setting::Store),
            "file:///home/alice/.local/share/kessl/default"
        );
    }
}

#[test]
fn the_vault_name_picks_the_default_folders() {
    let home = Home::new();
    let machine = home.load(Program::Bridge, &[("KESSL_VAULT", "work")]);

    let work = home.path("config/kessl/work");
    assert_eq!(text_of(&machine, Setting::Dir), work.to_str().unwrap());
    assert_eq!(
        text_of(&machine, Setting::Store),
        format!("file://{}", home.path("data/kessl/work").display())
    );
    assert_eq!(
        text_of(&machine, Setting::BridgeTokenFile),
        work.join("bridge.token").to_str().unwrap()
    );
}

#[test]
fn a_setting_comes_from_its_flag_then_its_variable_then_the_config_file_then_its_default() {
    let home = Home::new();
    let config_file = home.dir("default").join("config.toml");
    let listen = |flag: Option<&str>, variables: &[(&str, &str)]| {
        let flags = [(Setting::Listen, flag.map(str::to_owned))];
        let machine = Machine::load(Program::Server, flags, home.environment(variables)).unwrap();
        let value = machine.get(Setting::Listen).ok()?;

        Some((value.text, value.source))
    };
    let variable = [("KESSL_LISTEN", "127.0.0.1:2")];

    assert_eq!(listen(None, &[]), None);

    fs::write(&config_file, "listen = \"127.0.0.1:3\"\n").unwrap();
    assert_eq!(
        listen(None, &[]),
        Some(("127.0.0.1:3".to_owned(), Source::File(config_file)))
    );
    assert_eq!(
        listen(None, &variable),
        Some(("127.0.0.1:2".to_owned(), Source::Variable))
    );
    assert_eq!(
        listen(Some("127.0.0.1:1"), &variable),
        Some(("127.0.0.1:1".to_owned(), Source::Flag))
    );
}

#[test]
fn the_three_programs_read_the_same_config_file_each_for_its_own_settings() {
    let home = Home::new();
    let text = r#"
        store = "memory:///"
        listen = "127.0.0.1:7400"
        server = "http://127.0.0.1:7400"
        client-token-file = "/run/client.token"
        bridge-token-file = "/run/bridge.token"
    "#;
    fs::write(home.dir("default").join("config.toml"), text).unwrap();

    let server = home.load(Program::Server, &[]);
    assert_eq!(text_of(&server, Setting::Store), "memory:///");
    assert_eq!(text_of(&server, Setting::Listen), "127.0.0.1:7400");

    let bridge = home.load(Program::Bridge, &[]);
    assert_eq!(text_of(&bridge, Setting::Server), "http://127.0.0.1:7400");
    assert_eq!(
        text_of(&bridge, Setting::BridgeTokenFile),
        "/run/bridge.token"
    );

    let client = home.load(Program::Client, &[]);
    assert_eq!(text_of(&client, Setting::Server), "http://127.0.0.1:7400");
    assert_eq!(
        text_of(&client, Setting::ClientTokenFile),
        "/run/client.token"
    );
}

#[test]
fn a_dir_from_the_flag_or_the_variable_holds_the_config_file_and_the_token_files() {
    let home = Home::new();
    let own = home.path("own");
    fs::create_dir(&own).unwrap();
    fs::write(own.join("config.toml"), "listen = \"127.0.0.1:7400\"\n").unwrap();
    let own = own.to_str().unwrap();
    let flag = [(Setting::Dir, Some(own.to_owned()))];

    let by_flag = Machine::load(Program::Client, flag, home.environment(&[])).unwrap();
    let by_variable = home.load(Program::Client, &[("KESSL_DIR", own)]);

    for (machine, source) in [(by_flag, Source::Flag), (by_variable, Source::Variable)] {
        let dir = machine.get(Setting::Dir).unwrap();
        assert_eq!((dir.text.as_str(), dir.source), (own, source));
        assert_eq!(text_of(&machine, Setting::Listen), "127.0.0.1:7400");
        assert_eq!(
            text_of(&machine, Setting::ClientTokenFile),
            format!("{own}/client.token")
        );
        assert_eq!(
            text_of(&machine, Setting::BridgeTokenFile),
            format!("{own}/bridge.token")
        );
    }
}

#[test]
fn only_the_client_takes_the_vault_name_from_a_file_kessl_upward() {
    let home = Home::new();
    fs::create_dir_all(home.path("current")).unwrap();
    let vault_file = home.path(".kessl");
    fs::write(&vault_file, "work\nnot the name\n").unwrap();
    let vault = |program: Program, variables: &[(&str, &str)]| {
        let machine = home.load(program, variables);

        (machine.vault().text.clone(), machine.vault().source.clone())
    };

    assert_eq!(
        vault(Program::Client, &[]),
        ("work".to_owned(), Source::File(vault_file))
    );
    assert_eq!(
        vault(Program::Client, &[("KESSL_VAULT", "play")]),
        ("play".to_owned(), Source::Variable)
    );
    for program in [Program::Server, Program::Bridge] {
        assert_eq!(vault(program, &[]), ("default".to_owned(), Source::Default));
    }
}

#[test]
fn a_bad_vault_name_is_refused_with_its_place_before_a_folder_is_read() {
    let home = Home::new();
    let too_long = "a".repeat(65);

    for name in ["Work", "a b", "a/b", "..", "ä", &too_long] {
        let by_variable = Machine::load(
            Program::Server,
            [],
            home.environment(&[("KESSL_VAULT", name)]),
        );
        let reason = by_variable.err().unwrap().to_string();
        assert!(
            reason.starts_with("the variable KESSL_VAULT gives"),
            "{reason}"
        );

        let flag = [(Setting::Vault, Some(name.to_owned()))];
        let by_flag = Machine::load(Program::Server, flag, home.environment(&[]));
        let reason = by_flag.err().unwrap().to_string();
        assert!(reason.starts_with("the flag --vault gives"), "{reason}");
    }

    let empty = [(Setting::Vault, Some(String::new()))];
    assert!(Machine::load(Program::Server, empty, home.environment(&[])).is_err());

    fs::create_dir_all(home.path("current")).unwrap();
    fs::write(home.path("current/.kessl"), "Not A Name\n").unwrap();
    let by_file = Machine::load(Program::Client, [], home.environment(&[]));
    let reason = by_file.err().unwrap().to_string();
    assert!(reason.starts_with("the file "), "{reason}");
    assert!(reason.contains(".kessl gives \"Not A Name\""), "{reason}");
}

#[test]
fn the_socket_of_the_vault_is_the_default_of_server_and_a_url_wins_over_it() {
    let home = Home::new();
    fs::write(
        home.dir("work").join("server.address"),
        "http://127.0.0.1:7400\n",
    )
    .unwrap();

    let socket = home
        .load(Program::Bridge, &[("KESSL_VAULT", "work")])
        .get(Setting::Server)
        .unwrap();
    let expected = home.path("runtime/kessl/work.sock");
    assert_eq!(socket.text, expected.to_str().unwrap());
    assert_eq!(socket.source, Source::Default);

    fs::write(
        home.dir("default").join("config.toml"),
        "server = \"http://127.0.0.1:7500/\"\n",
    )
    .unwrap();
    let machine = home.load(Program::Bridge, &[]);
    assert_eq!(text_of(&machine, Setting::Server), "http://127.0.0.1:7500");
}

#[test]
fn a_machine_with_no_runtime_folder_gives_no_default_server() {
    for runtime in [None, Some("")] {
        let variables: Vec<(&str, &str)> = runtime
            .map(|folder| ("XDG_RUNTIME_DIR", folder))
            .into_iter()
            .collect();
        let machine = Machine::load(Program::Client, [], environment(&variables, None)).unwrap();

        let refused = machine.get(Setting::Server).unwrap_err();
        assert!(matches!(refused, Error::NoRuntimeDir), "{refused}");
        assert!(matches!(machine.socket(), Err(Error::NoRuntimeDir)));
    }
}

#[test]
fn a_machine_with_no_home_gives_the_settings_that_need_no_folder() {
    let variables = [("KESSL_SERVER", "http://127.0.0.1:7400")];
    let machine = Machine::load(Program::Client, [], environment(&variables, None)).unwrap();

    assert_eq!(text_of(&machine, Setting::Vault), "default");
    assert_eq!(text_of(&machine, Setting::Server), "http://127.0.0.1:7400");
    assert!(matches!(
        machine.get(Setting::Listen),
        Err(Error::OnlySocket)
    ));
    for setting in [Setting::Dir, Setting::Store, Setting::ClientTokenFile] {
        let refused = machine.get(setting).unwrap_err();
        assert!(matches!(refused, Error::NoHome), "{refused}");
    }
}

#[test]
fn a_config_file_with_a_mistake_stops_the_load() {
    let home = Home::new();
    let config_file = home.dir("default").join("config.toml");
    fs::write(&config_file, "lsiten = \"127.0.0.1:7400\"\n").unwrap();

    for program in [Program::Server, Program::Bridge, Program::Client] {
        let refused = Machine::load(program, [], home.environment(&[]));
        let reason = refused.err().unwrap().to_string();

        assert!(
            reason.starts_with(config_file.to_str().unwrap()),
            "{reason}"
        );
        assert!(reason.contains("`lsiten` is no setting"), "{reason}");
    }
}

#[test]
fn a_data_home_with_the_marks_of_a_url_in_its_name_is_the_default_storage() {
    let variables = [
        ("HOME", "/home/alice"),
        ("XDG_DATA_HOME", "/da#ta 100%41?x"),
    ];
    let machine = Machine::load(Program::Server, [], environment(&variables, None)).unwrap();

    assert_eq!(
        text_of(&machine, Setting::Store),
        "file:///da%23ta%20100%2541%3Fx/kessl/default"
    );

    let relative = [("HOME", "/home/alice"), ("XDG_DATA_HOME", "data")];
    let machine = Machine::load(Program::Server, [], environment(&relative, None)).unwrap();
    let refused = machine.get(Setting::Store).unwrap_err().to_string();
    assert!(refused.contains("is no absolute folder"), "{refused}");
}

#[test]
fn a_program_lists_only_its_own_settings_and_takes_no_flag_of_another_program() {
    let home = Home::new();
    let names = |machine: &Machine| -> Vec<&str> {
        machine
            .every()
            .iter()
            .map(|(setting, _)| setting.name())
            .collect()
    };

    let server = home.load(Program::Server, &[]);
    assert_eq!(
        names(&server),
        ["vault", "dir", "store", "listen", "lock-after", "pinentry"]
    );
    let client = home.load(Program::Client, &[]);
    assert_eq!(
        names(&client),
        ["vault", "dir", "server", "client-token-file"]
    );

    let flags = [
        (Setting::Vault, Some("work".to_owned())),
        (Setting::Server, Some("http://127.0.0.1:7400".to_owned())),
    ];
    let server = Machine::load(Program::Server, flags, home.environment(&[])).unwrap();
    assert_eq!(text_of(&server, Setting::Vault), "work");
    let socket = home.path("runtime/kessl/work.sock");
    assert_eq!(text_of(&server, Setting::Server), socket.to_str().unwrap());
}

#[test]
fn a_setting_with_no_value_is_listed_with_the_reason() {
    let variables = [("XDG_CONFIG_HOME", "/config")];
    let machine = Machine::load(Program::Server, [], environment(&variables, None)).unwrap();

    let every = machine.every();

    let store = every
        .iter()
        .find(|(setting, _)| *setting == Setting::Store)
        .unwrap();
    assert!(matches!(store.1, Err(Error::NoHome)));
    let listen = every
        .iter()
        .find(|(setting, _)| *setting == Setting::Listen)
        .unwrap();
    assert!(matches!(listen.1, Err(Error::OnlySocket)));
}
