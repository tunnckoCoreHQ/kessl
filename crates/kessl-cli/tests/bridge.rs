//! The flags of the command `kessl bridge`, and the command `kessl bridge pair` against a local fake
//! server. The loop of the bridge has its tests in `kessl-fido`.
#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use kessl_core::settings::{Program, Setting};

const WAIT: Duration = Duration::from_secs(5);

/// What a fake server got in one request.
struct Request {
    method: String,
    path: String,
    authorization: Option<String>,
    body: Vec<u8>,
}

/// Starts a fake server that gives the same answer to every request. Returns its address and the
/// requests that it got.
fn fake_server(status: u16, answer: Vec<u8>) -> (String, Receiver<Request>) {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let address = format!("http://{}", server.server_addr());
    let (got, requests) = mpsc::channel();

    thread::spawn(move || {
        for mut request in server.incoming_requests() {
            let mut body = Vec::new();
            request.as_reader().read_to_end(&mut body).unwrap();
            let authorization = request
                .headers()
                .iter()
                .find(|header| header.field.equiv("Authorization"))
                .map(|header| header.value.to_string());
            let _ = got.send(Request {
                method: request.method().to_string(),
                path: request.url().to_string(),
                authorization,
                body,
            });

            let response = tiny_http::Response::from_data(answer.clone()).with_status_code(status);
            request.respond(response).unwrap();
        }
    });

    (address, requests)
}

/// The command `kessl bridge` with a config home, and with no variable of a setting from the test
/// run.
fn binary(config_home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kessl"));
    command
        .arg("bridge")
        .env("XDG_CONFIG_HOME", config_home)
        .env("XDG_RUNTIME_DIR", "/run/user/1000");
    for setting in Setting::ALL {
        command.env_remove(setting.variable());
    }

    command
}

/// Runs a command of the binary that must stop, and returns why it stops.
fn why_it_stops(command: &mut Command) -> String {
    let stopped = command.output().unwrap();

    assert!(!stopped.status.success());
    String::from_utf8(stopped.stderr).unwrap()
}

/// Runs the binary with a config home that holds no pairing, and returns why it stops.
fn why_the_binary_stops(flags: &[&str]) -> String {
    why_it_stops(binary(Path::new("/no-config-home")).args(flags))
}

/// A config home in the temp folder of the tests, with the folder of the vault `work`.
fn config_home_with_work(name: &str) -> (PathBuf, PathBuf) {
    let config_home = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let folder = config_home.join("kessl/work");
    fs::create_dir_all(&folder).unwrap();

    (config_home, folder)
}

/// Writes the pairing of the bridge with the vault `work`, with this address of a server.
fn pair_with_work(config_home: &Path, server: &str) {
    let folder = config_home.join("kessl-client/work");
    fs::create_dir_all(&folder).unwrap();
    let pairing = serde_json::json!({
        "server": server,
        "token": "t",
        "id": "i",
        "name": "n",
        "access": "sign",
    });

    fs::write(folder.join("kessl-bridge.json"), pairing.to_string()).unwrap();
}

#[test]
fn a_bridge_that_did_not_pair_pairs_over_the_socket_or_says_how_to_pair() {
    let over_the_socket = why_the_binary_stops(&[]);
    assert!(
        over_the_socket.contains("cannot reach the server at /run/user/1000/kessl/default.sock"),
        "{over_the_socket}"
    );

    let over_the_network =
        why_the_binary_stops(&["--vault", "work", "--server", "http://127.0.0.1:9"]);
    assert!(
        over_the_network.contains("`kessl bridge pair <url>`"),
        "{over_the_network}"
    );
}

#[test]
fn the_bridge_token_file_flag_wins_over_the_pairing() {
    let reason = why_the_binary_stops(&[
        "--vault",
        "work",
        "--bridge-token-file",
        "/no-folder/own.token",
    ]);

    assert!(reason.contains("/no-folder/own.token"), "{reason}");
    assert!(!reason.contains("pair"), "{reason}");
}

#[test]
fn the_bridge_token_file_comes_from_the_flag_then_the_variable_then_the_config_file() {
    let (config_home, folder) = config_home_with_work("token-file");
    let config = "bridge-token-file = \"/of-the-file/own.token\"\n";
    fs::write(folder.join("config.toml"), config).unwrap();
    let work = || {
        let mut command = binary(&config_home);
        command.args(["--vault", "work"]);

        command
    };

    let by_file = why_it_stops(&mut work());
    assert!(by_file.contains("/of-the-file/own.token"), "{by_file}");

    let variable = ("KESSL_BRIDGE_TOKEN_FILE", "/of-the-variable/own.token");
    let by_variable = why_it_stops(work().env(variable.0, variable.1));
    assert!(
        by_variable.contains("/of-the-variable/own.token"),
        "{by_variable}"
    );

    let flag = ["--bridge-token-file", "/of-the-flag/own.token"];
    let by_flag = why_it_stops(work().args(flag).env(variable.0, variable.1));
    assert!(by_flag.contains("/of-the-flag/own.token"), "{by_flag}");
}

#[test]
fn a_dir_holds_the_config_file_of_the_bridge() {
    let (_, own) = config_home_with_work("own-dir");
    fs::write(
        own.join("config.toml"),
        "server = \"http://127.0.0.1:7500\"\n",
    )
    .unwrap();
    let own = own.to_str().unwrap();

    let by_flag = why_the_binary_stops(&["--dir", own]);
    let by_variable = why_it_stops(binary(Path::new("/no-config-home")).env("KESSL_DIR", own));

    for reason in [by_flag, by_variable] {
        assert!(
            reason.contains("the server is http://127.0.0.1:7500\n"),
            "{reason}"
        );
        assert!(reason.contains("`kessl bridge pair <url>`"), "{reason}");
    }
}

#[test]
fn a_config_file_with_a_key_that_is_no_setting_stops_the_bridge() {
    let (config_home, folder) = config_home_with_work("no-setting");
    fs::write(
        folder.join("config.toml"),
        "sever = \"http://127.0.0.1:9\"\n",
    )
    .unwrap();

    let reason = why_it_stops(binary(&config_home).args(["--vault", "work"]));

    assert!(reason.contains("`sever` is no setting"), "{reason}");
    assert!(!reason.contains("the server is"), "{reason}");
}

#[test]
fn a_bad_vault_name_is_refused() {
    let too_long = "a".repeat(65);

    for name in ["", "Work", "a b", "a/b", "..", "ä", &too_long] {
        let reason = why_the_binary_stops(&[&format!("--vault={name}")]);

        assert!(reason.contains("--vault"), "{name:?}: {reason}");
        assert!(!reason.contains("the server is"), "{name:?}: {reason}");
    }
}

#[test]
fn the_server_comes_from_the_flag_then_the_variable_then_the_config_file_then_the_pairing() {
    let (config_home, folder) = config_home_with_work("socket-of-the-vault");
    let _ = fs::remove_file(folder.join("config.toml"));
    let _ = fs::remove_dir_all(config_home.join("kessl-client"));
    // The token file stops the bridge before it pairs or makes a device.
    let work = || {
        let mut command = binary(&config_home);
        command.args([
            "--vault",
            "work",
            "--bridge-token-file",
            "/no-folder/own.token",
        ]);

        command
    };

    let socket = why_it_stops(&mut work());
    assert!(
        socket.contains("the server is /run/user/1000/kessl/work.sock\n"),
        "{socket}"
    );

    pair_with_work(&config_home, "http://127.0.0.1:7400");
    let by_pairing = why_it_stops(&mut work());
    assert!(
        by_pairing.contains("the server is http://127.0.0.1:7400\n"),
        "{by_pairing}"
    );

    fs::write(
        folder.join("config.toml"),
        "server = \"http://127.0.0.1:7500/\"\n",
    )
    .unwrap();
    let by_file = why_it_stops(&mut work());
    assert!(
        by_file.contains("the server is http://127.0.0.1:7500\n"),
        "{by_file}"
    );

    let variable = ("KESSL_SERVER", "http://127.0.0.1:7600");
    let by_variable = why_it_stops(work().env(variable.0, variable.1));
    assert!(
        by_variable.contains("the server is http://127.0.0.1:7600\n"),
        "{by_variable}"
    );

    let flag = ["--server", "http://127.0.0.1:9"];
    let by_flag = why_it_stops(work().args(flag).env(variable.0, variable.1));
    assert!(
        by_flag.contains("the server is http://127.0.0.1:9\n"),
        "{by_flag}"
    );

    let default =
        why_it_stops(binary(&config_home).args(["--bridge-token-file", "/no-folder/own.token"]));
    assert!(
        default.contains("the server is /run/user/1000/kessl/default.sock\n"),
        "{default}"
    );
}

#[test]
fn the_binary_stops_when_its_user_has_no_runtime_folder_and_nothing_gives_an_address() {
    let (config_home, folder) = config_home_with_work("no-runtime-folder");
    let _ = fs::remove_file(folder.join("config.toml"));
    let _ = fs::remove_dir_all(config_home.join("kessl-client"));

    for runtime_folder in ["", "unset"] {
        let mut bridge = binary(&config_home);
        match runtime_folder {
            "unset" => bridge.env_remove("XDG_RUNTIME_DIR"),
            folder => bridge.env("XDG_RUNTIME_DIR", folder),
        };
        let reason = why_it_stops(&mut bridge);

        assert!(reason.contains("XDG_RUNTIME_DIR is not set"), "{reason}");
        assert!(!reason.contains("the server is"), "{reason}");
    }

    let flag = why_it_stops(
        binary(&config_home)
            .env_remove("XDG_RUNTIME_DIR")
            .args(["--server", "http://127.0.0.1:9"]),
    );
    assert!(
        flag.contains("the server is http://127.0.0.1:9\n"),
        "{flag}"
    );

    pair_with_work(&config_home, "http://127.0.0.1:7400");
    let by_pairing = why_it_stops(binary(&config_home).env_remove("XDG_RUNTIME_DIR").args([
        "--vault",
        "work",
        "--bridge-token-file",
        "/no-folder/own.token",
    ]));
    assert!(
        by_pairing.contains("the server is http://127.0.0.1:7400\n"),
        "{by_pairing}"
    );
}

#[test]
fn pair_sends_the_pairing_code_and_keeps_the_address_and_the_client_token() {
    let paired = br#"{"id":"0011223344556677","name":"bridge","access":"sign","paired":1,"expires":null,"token":"0011223344556677abc"}"#;
    let (address, requests) = fake_server(200, paired.to_vec());
    let config_home = tempfile::tempdir().unwrap();

    let pair = binary(config_home.path())
        .args([
            "pair",
            &format!("{address}/#the-pairing-code"),
            "--vault",
            "work",
        ])
        .output()
        .unwrap();

    let note = String::from_utf8_lossy(&pair.stderr);
    assert!(pair.status.success(), "{note}");
    assert!(note.contains("as bridge, with the access sign"), "{note}");
    let got = requests.recv_timeout(WAIT).unwrap();
    assert_eq!(
        (got.method.as_str(), got.path.as_str()),
        ("POST", "/v1/pair")
    );
    assert_eq!(got.authorization, None);
    assert_eq!(got.body, br#"{"code":"the-pairing-code"}"#);
    let file = config_home
        .path()
        .join("kessl-client/work/kessl-bridge.json");
    let kept: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(kept["server"], address);
    assert_eq!(kept["token"], "0011223344556677abc");
    assert_eq!(kept["access"], "sign");
    let mode = fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_refused_pairing_code_keeps_no_pairing() {
    let refused =
        br#"{"error":"wrong_code","message":"the pairing code is wrong, was used, or ended"}"#;
    let (address, _requests) = fake_server(403, refused.to_vec());
    let config_home = tempfile::tempdir().unwrap();

    let pair = binary(config_home.path())
        .args(["pair", &format!("{address}/#the-pairing-code")])
        .output()
        .unwrap();

    let reason = String::from_utf8_lossy(&pair.stderr);
    assert!(!pair.status.success());
    assert!(reason.contains("the pairing code is wrong"), "{reason}");
    assert!(!config_home.path().join("kessl-client").exists());
}

#[test]
fn the_flags_are_the_settings_of_the_bridge() {
    let help = Command::new(env!("CARGO_BIN_EXE_kessl"))
        .args(["bridge", "--help"])
        .output()
        .unwrap();
    let help = String::from_utf8(help.stdout).unwrap();

    for setting in Setting::ALL {
        let of_the_bridge = setting.programs().contains(&Program::Bridge);
        let flag = format!("{} <", setting.flag());
        assert_eq!(help.contains(&flag), of_the_bridge, "{flag}: {help}");
    }
    assert!(help.contains("KESSL_<NAME>"), "{help}");
}

#[test]
fn the_bridge_refuses_the_flags_of_the_client() {
    for (flag, given) in [
        ("--json", "--json"),
        ("--client-token-file", "--client-token-file=/own.token"),
    ] {
        for arguments in [["bridge", given], [given, "bridge"]] {
            let refused = Command::new(env!("CARGO_BIN_EXE_kessl"))
                .args(arguments)
                .output()
                .unwrap();

            let reason = String::from_utf8(refused.stderr).unwrap();
            assert_eq!(refused.status.code(), Some(2), "{arguments:?}: {reason}");
            assert!(
                reason.contains(&format!("the bridge takes no {flag}")),
                "{arguments:?}: {reason}"
            );
        }
    }
}
