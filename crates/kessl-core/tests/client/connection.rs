//! The connection of the CLI and of the bridge: the order of the sources of the token, the reuse
//! of a pairing, and the answers of the HTTP API, with an `Environment` of the test and a fake
//! server on the socket of the vault.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use kessl_core::client::{Address, Client, Connection, Error, Request};
use kessl_core::settings::{Environment, Machine, Program, Setting};
use serde_json::{Value, json};
use tempfile::TempDir;

const TIMEOUT: Duration = Duration::from_secs(5);

/// The folders of one test: a config home, and a runtime folder for the socket of the vault
/// `default`.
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

    /// The socket of the vault `default`, with its folder made.
    fn socket(&self) -> PathBuf {
        let folder = self.path("runtime/kessl");
        fs::create_dir_all(&folder).unwrap();

        folder.join("default.sock")
    }

    /// The settings of a program with these flags, and with the two XDG variables of this home
    /// and these variables.
    fn settings(
        &self,
        program: Program,
        flags: &[(Setting, &str)],
        variables: &[(&str, &str)],
    ) -> Machine {
        let config = self.path("config");
        let runtime = self.path("runtime");
        let xdg = [
            ("XDG_CONFIG_HOME", config.to_str().unwrap()),
            ("XDG_RUNTIME_DIR", runtime.to_str().unwrap()),
        ];
        let environment = Environment {
            variables: [&xdg, variables]
                .concat()
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect(),
            current_dir: None,
        };
        let flags = flags
            .iter()
            .map(|(setting, flag)| (*setting, Some((*flag).to_owned())));

        Machine::load(program, flags, environment).unwrap()
    }

    /// The connection of a program with these flags and variables.
    fn connect(
        &self,
        program: Program,
        flags: &[(Setting, &str)],
        variables: &[(&str, &str)],
    ) -> Result<Connection, Error> {
        Client::new(&self.settings(program, flags, variables))?.connect(TIMEOUT)
    }

    /// The token that a program sends with these flags and variables.
    fn token(
        &self,
        program: Program,
        flags: &[(Setting, &str)],
        variables: &[(&str, &str)],
    ) -> String {
        match self.connect(program, flags, variables) {
            Ok(connection) => connection.token().to_owned(),
            Err(error) => panic!("no token: {error}"),
        }
    }

    /// Writes a file that holds a token, and gives its path.
    fn token_file(&self, name: &str, token: &str) -> String {
        let file = self.path(name);
        fs::write(&file, format!("{token}\n")).unwrap();

        file.to_str().unwrap().to_owned()
    }

    /// Writes the config file of the vault `default`.
    fn config_file(&self, text: &str) {
        let folder = self.path("config/kessl/default");
        fs::create_dir_all(&folder).unwrap();

        fs::write(folder.join("config.toml"), text).unwrap();
    }

    fn pairing_file(&self, program: Program) -> PathBuf {
        self.path("config/kessl-client/default")
            .join(format!("{}.json", program.name()))
    }

    /// Writes the pairing of a program with the vault `default`.
    fn keep_pairing(&self, program: Program, server: Option<&str>, token: &str) {
        let file = self.pairing_file(program);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        let pairing = json!({
            "server": server,
            "token": token,
            "id": "0011223344556677",
            "name": program.name(),
            "access": "full",
        });

        fs::write(file, pairing.to_string()).unwrap();
    }

    fn kept_pairing(&self, program: Program) -> Value {
        let text = fs::read_to_string(self.pairing_file(program)).unwrap();

        serde_json::from_str(&text).unwrap()
    }
}

/// What a fake server got in one request.
struct Got {
    method: String,
    path: String,
    authorization: Option<String>,
    content_type: Option<String>,
    body: String,
}

/// Starts a fake server on a socket that gives the same answer to every request. It returns the
/// requests that it got.
fn fake_server(socket: &Path, status: u16, answer: &str) -> Receiver<Got> {
    let server = tiny_http::Server::http_unix(socket).unwrap();
    let answer = answer.to_owned();
    let (got, requests) = mpsc::channel();

    thread::spawn(move || {
        for mut request in server.incoming_requests() {
            let header = |name: &'static str| {
                request
                    .headers()
                    .iter()
                    .find(|header| header.field.equiv(name))
                    .map(|header| header.value.to_string())
            };
            let authorization = header("Authorization");
            let content_type = header("Content-Type");
            let mut body = String::new();
            request.as_reader().read_to_string(&mut body).unwrap();
            let _ = got.send(Got {
                method: request.method().to_string(),
                path: request.url().to_owned(),
                authorization,
                content_type,
                body,
            });

            let response =
                tiny_http::Response::from_string(answer.clone()).with_status_code(status);
            request.respond(response).unwrap();
        }
    });

    requests
}

fn no_connection(result: Result<Connection, Error>) -> Error {
    match result {
        Ok(connection) => panic!("a connection with the token {}", connection.token()),
        Err(error) => error,
    }
}

#[test]
fn the_cli_takes_the_service_key_then_the_flag_then_the_variable_then_the_token_file_then_the_pairing()
 {
    let home = Home::new();
    home.keep_pairing(Program::Client, None, "of-the-pairing");
    let of_config_file = home.token_file("config.token", "of-the-config-file");
    home.config_file(&format!("client-token-file = \"{of_config_file}\"\n"));
    let of_flag = home.token_file("flag.token", " of-the-flag ");
    let flag = [(Setting::ClientTokenFile, of_flag.as_str())];
    let service_key = ("KESSL_SERVICE_KEY", " a-service-key\n");
    let in_variable = ("KESSL_TOKEN", "of-the-variable");
    let token = |flags: &[(Setting, &str)], variables: &[(&str, &str)]| {
        home.token(Program::Client, flags, variables)
    };

    assert_eq!(token(&flag, &[service_key, in_variable]), "a-service-key");
    assert_eq!(token(&flag, &[in_variable]), "of-the-flag");
    assert_eq!(token(&[], &[in_variable]), "of-the-variable");
    assert_eq!(token(&[], &[]), "of-the-config-file");

    // The variable of the setting wins over the config file, and `KESSL_TOKEN` wins over both.
    let of_variable_file = home.token_file("variable.token", "of-the-variable-file");
    let file_variable = ("KESSL_CLIENT_TOKEN_FILE", of_variable_file.as_str());
    assert_eq!(token(&[], &[file_variable]), "of-the-variable-file");
    assert_eq!(token(&[], &[file_variable, in_variable]), "of-the-variable");

    // An empty variable is not set.
    fs::remove_file(home.path("config/kessl/default/config.toml")).unwrap();
    let empty = [("KESSL_SERVICE_KEY", ""), ("KESSL_TOKEN", "")];
    assert_eq!(token(&[], &empty), "of-the-pairing");
}

#[test]
fn the_bridge_takes_its_token_file_then_its_pairing_and_no_variable_of_the_cli() {
    let home = Home::new();
    home.keep_pairing(Program::Bridge, None, "of-the-pairing");
    let of_the_cli = [
        ("KESSL_SERVICE_KEY", "a-service-key"),
        ("KESSL_TOKEN", "of-the-cli"),
    ];
    let token = |flags: &[(Setting, &str)], variables: &[(&str, &str)]| {
        home.token(Program::Bridge, flags, variables)
    };

    assert_eq!(token(&[], &of_the_cli), "of-the-pairing");

    let of_config_file = home.token_file("config.token", "of-the-config-file");
    home.config_file(&format!("bridge-token-file = \"{of_config_file}\"\n"));
    assert_eq!(token(&[], &of_the_cli), "of-the-config-file");

    let of_variable_file = home.token_file("variable.token", "of-the-variable-file");
    let file_variable = ("KESSL_BRIDGE_TOKEN_FILE", of_variable_file.as_str());
    assert_eq!(token(&[], &[file_variable]), "of-the-variable-file");

    let of_flag = home.token_file("flag.token", "of-the-flag");
    let flag = [(Setting::BridgeTokenFile, of_flag.as_str())];
    assert_eq!(token(&flag, &[file_variable]), "of-the-flag");
}

#[test]
fn the_client_reads_its_token_file_only_when_it_connects() {
    let home = Home::new();
    let cases = [
        (
            Program::Client,
            Setting::ClientTokenFile,
            "cannot read the client token in /no-folder/own.token: ",
        ),
        (
            Program::Bridge,
            Setting::BridgeTokenFile,
            "cannot read the client token of the bridge in /no-folder/own.token: ",
        ),
    ];

    for (program, setting, reason) in cases {
        let settings = home.settings(program, &[(setting, "/no-folder/own.token")], &[]);
        let client = Client::new(&settings).unwrap();
        let socket = home.path("runtime/kessl/default.sock");
        assert!(matches!(client.address(), Address::Socket(found) if *found == socket));

        let error = no_connection(client.connect(TIMEOUT));

        assert!(matches!(error, Error::TokenFile { .. }), "{error:?}");
        assert!(error.to_string().starts_with(reason), "{error}");
    }
}

#[test]
fn the_client_token_of_a_pairing_goes_only_to_the_server_of_that_pairing() {
    let home = Home::new();
    home.keep_pairing(
        Program::Client,
        Some("http://127.0.0.1:7400"),
        "of-the-pairing",
    );
    home.keep_pairing(Program::Bridge, None, "of-the-socket");

    let paired = Client::new(&home.settings(Program::Client, &[], &[])).unwrap();
    assert!(matches!(paired.address(), Address::Url(url) if url == "http://127.0.0.1:7400"));
    assert_eq!(paired.connect(TIMEOUT).unwrap().token(), "of-the-pairing");

    let other_server = [(Setting::Server, "http://127.0.0.1:9")];
    let cases = [
        (
            Program::Client,
            "this client is not paired with the server at http://127.0.0.1:9: `kessl pair <url>` pairs it",
        ),
        (
            Program::Bridge,
            "the bridge is not paired with the server at http://127.0.0.1:9: `kessl bridge pair <url>` pairs it",
        ),
    ];
    for (program, reason) in cases {
        let error = no_connection(home.connect(program, &other_server, &[]));

        assert!(matches!(error, Error::NotPaired { .. }), "{error:?}");
        assert_eq!(error.to_string(), reason);
    }
}

#[test]
fn a_client_with_no_token_pairs_over_the_socket_once_and_then_uses_its_pairing() {
    let cases = [
        (Program::Client, "kessl", "full"),
        (Program::Bridge, "kessl-bridge", "sign"),
    ];

    for (program, name, access) in cases {
        let home = Home::new();
        let paired = json!({"id": "0011223344556677", "name": name, "access": access, "token": "a-new-token"});
        let requests = fake_server(&home.socket(), 200, &paired.to_string());
        let settings = home.settings(program, &[], &[]);

        let first = Client::new(&settings).unwrap().connect(TIMEOUT).unwrap();
        assert_eq!(first.token(), "a-new-token");
        assert!(first.paired_now());
        let pair = requests.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(
            (pair.method.as_str(), pair.path.as_str()),
            ("POST", "/v1/pair")
        );
        assert_eq!(pair.authorization, None);
        let sent: Value = serde_json::from_str(&pair.body).unwrap();
        assert_eq!(sent, json!({"name": name, "access": access}));
        assert_eq!(
            home.kept_pairing(program),
            json!({"server": null, "token": "a-new-token", "id": "0011223344556677", "name": name, "access": access})
        );

        let second = Client::new(&settings).unwrap().connect(TIMEOUT).unwrap();
        assert_eq!(second.token(), "a-new-token");
        assert!(!second.paired_now());
        // The next request that the server gets is the one of the second connection.
        second.request(Request::Get, "/v1/status").unwrap();
        let status = requests.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(status.path, "/v1/status");
        assert_eq!(status.authorization.as_deref(), Some("Bearer a-new-token"));
    }
}

#[test]
fn a_server_that_refuses_the_pairing_leaves_no_pairing() {
    let home = Home::new();
    let refusal = json!({"error": "wrong_code", "message": "a client pairs with no pairing code only over the socket"});
    fake_server(&home.socket(), 403, &refusal.to_string());

    let error = no_connection(home.connect(Program::Client, &[], &[]));

    let Error::Refused {
        status,
        code,
        message,
    } = error
    else {
        panic!("{error:?}");
    };
    assert_eq!((status, code.as_str()), (403, "wrong_code"));
    assert_eq!(
        message,
        "a client pairs with no pairing code only over the socket"
    );
    assert!(!home.pairing_file(Program::Client).exists());
}

#[test]
fn each_request_sends_the_token_and_its_json_body() {
    let home = Home::new();
    let requests = fake_server(&home.socket(), 200, "{}");
    let connection = home
        .connect(Program::Client, &[], &[("KESSL_TOKEN", "a-token")])
        .unwrap();
    let body = json!({"name": "mail"});

    connection
        .request(Request::Put(&body), "/v1/entries/1")
        .unwrap();
    connection.request(Request::Post(None), "/v1/lock").unwrap();
    connection
        .request(Request::Delete, "/v1/entries/1")
        .unwrap();

    let put = requests.recv_timeout(TIMEOUT).unwrap();
    assert_eq!(
        (put.method.as_str(), put.path.as_str()),
        ("PUT", "/v1/entries/1")
    );
    assert_eq!(put.authorization.as_deref(), Some("Bearer a-token"));
    assert_eq!(put.content_type.as_deref(), Some("application/json"));
    assert_eq!(serde_json::from_str::<Value>(&put.body).unwrap(), body);
    let lock = requests.recv_timeout(TIMEOUT).unwrap();
    assert_eq!((lock.method.as_str(), lock.body.as_str()), ("POST", ""));
    assert_eq!(lock.content_type, None);
    let delete = requests.recv_timeout(TIMEOUT).unwrap();
    assert_eq!(delete.method, "DELETE");
}

#[test]
fn an_answer_gives_its_json_and_an_error_answer_gives_its_status_code_and_message() {
    let cases = [
        (200, r#"{"locked":false}"#, Ok(json!({"locked": false}))),
        (204, "", Ok(Value::Null)),
        (
            423,
            r#"{"error":"locked","message":"the server is locked"}"#,
            Err((423, "locked", "the server is locked")),
        ),
        (
            500,
            "no JSON",
            Err((500, "failed", "the server answered with the status 500")),
        ),
        (
            401,
            r#"{"error":"wrong_token"}"#,
            Err((
                401,
                "wrong_token",
                "the server answered with the status 401",
            )),
        ),
    ];

    for (status, answer, expected) in cases {
        let home = Home::new();
        fake_server(&home.socket(), status, answer);
        let connection = home
            .connect(Program::Client, &[], &[("KESSL_TOKEN", "a-token")])
            .unwrap();

        let got = connection.request(Request::Get, "/v1/status");

        match (got, expected) {
            (Ok(body), Ok(expected)) => assert_eq!(body, expected, "{status}"),
            (
                Err(Error::Refused {
                    status,
                    code,
                    message,
                }),
                Err(expected),
            ) => {
                assert_eq!((status, code.as_str(), message.as_str()), expected);
            }
            (got, _) => panic!("{status}: {got:?}"),
        }
    }
}

#[test]
fn a_socket_with_no_server_is_not_reachable() {
    let home = Home::new();
    let socket = home.socket();
    let connection = home
        .connect(Program::Client, &[], &[("KESSL_TOKEN", "a-token")])
        .unwrap();

    let error = connection.request(Request::Get, "/v1/status").unwrap_err();

    let reason = format!("cannot reach the server at {}: ", socket.display());
    assert!(matches!(error, Error::NotReachable { .. }), "{error:?}");
    assert!(error.to_string().starts_with(&reason), "{error}");
}
