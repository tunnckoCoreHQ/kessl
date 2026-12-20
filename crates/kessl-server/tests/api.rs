//! The HTTP API of the server, driven through the router in process.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use kessl_core::vault::{KeyPair, Storage, UnsealedServerKey, Vault};
use kessl_server::{ClientAccess, Clients, Clock, Error, KeyProtection, Opener, Server, Via};
use serde_json::{Value, json};
use tower::ServiceExt;

const PIN: &str = "1234";
const HALF_AN_HOUR: u64 = 30 * 60;

/// A protection that seals nothing, for a machine with no TPM.
struct Plain;

impl KeyProtection for Plain {
    fn seal(&self, server_key: &[u8]) -> io::Result<Vec<u8>> {
        Ok(server_key.to_vec())
    }

    fn unseal(&self, sealed: &[u8]) -> io::Result<Vec<u8>> {
        Ok(sealed.to_vec())
    }
}

/// The time of the clock of a machine when a test sets no other, in seconds since the Unix epoch.
const NOW: u64 = 1_766_188_800;

/// The clock of a test, in milliseconds: the time that the test set.
struct TestClock(AtomicU64);

impl TestClock {
    fn set(&self, now: u64) {
        self.0.store(now * 1000, Ordering::Relaxed);
    }

    fn pass(&self, seconds: u64) {
        self.pass_millis(seconds * 1000);
    }

    fn pass_millis(&self, milliseconds: u64) {
        self.0.fetch_add(milliseconds, Ordering::Relaxed);
    }

    /// The whole seconds since the Unix epoch.
    fn seconds(&self) -> u64 {
        self.now().as_secs()
    }
}

impl Clock for TestClock {
    fn now(&self) -> Duration {
        Duration::from_millis(self.0.load(Ordering::Relaxed))
    }
}

/// One machine: a storage, a clock, what `init` leaves for the server, and the client token of a
/// client with the access `full`.
struct Machine {
    storage: Storage,
    sealed_server_key: Vec<u8>,
    token: String,
    clock: Arc<TestClock>,
}

impl Machine {
    /// A machine with a vault that has no PIN.
    async fn init() -> Self {
        Self::init_with(None).await
    }

    async fn init_with(pin: Option<&str>) -> Self {
        let storage = kessl_core::vault::storage_from_url("memory:///", []).unwrap();
        let made = kessl_server::init(storage.clone(), &Plain, pin)
            .await
            .unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(NOW * 1000)));

        let clients = Clients::new(storage.clone(), clock.clone());
        let pairing_code = clients
            .pairing_code("test", ClientAccess::Full)
            .await
            .unwrap();
        let token = clients.pair(&pairing_code.code).await.unwrap().token;

        Self {
            storage,
            sealed_server_key: made.sealed_server_key,
            token,
            clock,
        }
    }

    /// A locked server on this machine with this idle time, and its client.
    fn server(&self, idle_time: Option<Duration>) -> (Server, Client) {
        let server = Server::new(
            self.storage.clone(),
            Arc::new(Plain),
            self.clock.clone(),
            None,
            self.sealed_server_key.clone(),
            idle_time,
        );
        let client = Client {
            router: server.router(Via::Socket),
            token: Some(self.token.clone()),
        };

        (server, client)
    }

    /// Builds the whole server state again on the same storage, as `run` does after a restart.
    async fn run(&self) -> Client {
        let (server, client) = self.server(None);
        server.unlock(None).await.unwrap();

        client
    }

    /// The secret of an entry as the storage holds it. The API gives no credential of a passkey.
    #[cfg(feature = "passkey")]
    async fn stored_secret(&self, site: &str, id: &str) -> Value {
        let server_key = std::str::from_utf8(&self.sealed_server_key).unwrap();
        let server_key = KeyPair::from_text(server_key).unwrap();
        let vault: Vault = Vault::open(self.storage.clone(), &server_key)
            .await
            .unwrap();

        json!(vault.get(site, id).await.unwrap().secret)
    }
}

struct Client {
    router: Router,
    token: Option<String>,
}

impl Client {
    async fn send(
        &self,
        method: Method,
        path: &str,
        content_type: &str,
        body: Body,
    ) -> (StatusCode, Vec<u8>) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, content_type);
        if let Some(token) = &self.token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }

        let response = self
            .router
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();

        (status, bytes.to_vec())
    }

    async fn json(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let body = match body {
            Some(value) => Body::from(value.to_string()),
            None => Body::empty(),
        };
        let (status, bytes) = self.send(method, path, "application/json", body).await;
        let value = match bytes.is_empty() {
            true => Value::Null,
            false => serde_json::from_slice(&bytes).unwrap(),
        };

        (status, value)
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        self.json(Method::GET, path, None).await
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.json(Method::POST, path, Some(body)).await
    }
}

#[tokio::test]
async fn a_request_without_the_client_token_gets_401() {
    let machine = Machine::init().await;
    let mut client = machine.run().await;

    client.token = None;
    let (status, body) = client.get("/v1/status").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "unauthorized");
    assert!(body["message"].is_string());

    client.token = Some("not-the-client-token".to_owned());
    for (method, path) in [
        (Method::GET, "/v1/status"),
        (Method::POST, "/v1/lock"),
        (Method::POST, "/v1/unlock"),
        (Method::GET, "/v1/entries"),
        (Method::POST, "/v1/entries"),
        (Method::GET, "/v1/entries/example.com/00"),
        (Method::PUT, "/v1/entries/example.com/00"),
        (Method::DELETE, "/v1/entries/example.com/00"),
        (Method::POST, "/v1/entries/example.com/00/code"),
        (Method::POST, "/v1/entries/example.com/00/derive"),
        (Method::POST, "/v1/generate"),
        (Method::POST, "/v1/ctap"),
    ] {
        let (status, _) = client.json(method.clone(), path, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }
}

/// Each request of the API, with the bearers that get past the check of the token: `none` for a
/// request with no token, `full` and `sign` for a paired client with that access, and `read` and
/// `write` for a service key with that access. Every other bearer gets `401`.
#[tokio::test]
async fn each_route_lets_through_only_the_bearers_that_it_names() {
    let machine = Machine::init().await;
    let user = machine.run().await;
    let clients = Clients::new(machine.storage.clone(), machine.clock.clone());
    let pairing_code = clients
        .pairing_code("bridge", ClientAccess::Sign)
        .await
        .unwrap();
    let bridge_token = clients.pair(&pairing_code.code).await.unwrap().token;

    let mut bearers = vec![
        ("none", None),
        ("full", Some(machine.token.clone())),
        ("sign", Some(bridge_token)),
    ];
    for access in ["read", "write"] {
        let new = json!({"name": access, "access": access});
        let (status, made) = user.post("/v1/service-keys", new).await;
        assert_eq!(status, StatusCode::CREATED, "{access}");
        bearers.push((access, Some(made["key"].as_str().unwrap().to_owned())));
    }

    let table = [
        ("GET /v1/status", "full sign read write"),
        ("POST /v1/lock", "full"),
        ("POST /v1/unlock", "full"),
        ("POST /v1/pair", "none full sign read write"),
        ("GET /v1/clients", "full"),
        ("POST /v1/clients", "full"),
        ("DELETE /v1/clients/00", "full"),
        ("GET /v1/entries", "full read write"),
        ("POST /v1/entries", "full write"),
        ("GET /v1/entries/example.com/00", "full read write"),
        ("PUT /v1/entries/example.com/00", "full write"),
        ("DELETE /v1/entries/example.com/00", "full write"),
        ("POST /v1/entries/example.com/00/code", "full read write"),
        ("POST /v1/entries/example.com/00/derive", "full read write"),
        ("POST /v1/generate", "full read write"),
        ("GET /v1/service-keys", "full"),
        ("POST /v1/service-keys", "full"),
        ("DELETE /v1/service-keys/00", "full"),
        ("POST /v1/ctap", "full sign"),
        // A request that no route takes needs what a route that names no access needs.
        ("GET /v1/nothing", "full"),
        ("PUT /v1/status", "full"),
        ("PATCH /v1/entries", "full"),
    ];
    for (request, lets_through) in table {
        let (method, path) = request.split_once(' ').unwrap();
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        for (name, token) in &bearers {
            let client = Client {
                router: user.router.clone(),
                token: token.clone(),
            };
            let (status, body) = client
                .send(method.clone(), path, "application/json", Body::empty())
                .await;

            let let_through = lets_through.split(' ').any(|bearer| bearer == *name);
            let request = format!("{request} with {name}");
            assert_eq!(status != StatusCode::UNAUTHORIZED, let_through, "{request}");
            if !let_through {
                let body: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(body["error"], "unauthorized", "{request}");
            }
        }
    }
}

#[tokio::test]
async fn a_locked_server_refuses_every_request_for_an_entry_until_it_is_unlocked() {
    let machine = Machine::init().await;
    let client = machine.run().await;
    assert_eq!(
        client.get("/v1/status").await,
        (StatusCode::OK, json!({"locked": false}))
    );

    let (status, _) = client.json(Method::POST, "/v1/lock", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        client.get("/v1/status").await,
        (StatusCode::OK, json!({"locked": true}))
    );

    let mut for_an_entry = vec![
        (Method::GET, "/v1/entries"),
        (Method::POST, "/v1/entries"),
        (Method::GET, "/v1/entries/example.com/00"),
        (Method::PUT, "/v1/entries/example.com/00"),
        (Method::DELETE, "/v1/entries/example.com/00"),
        (Method::POST, "/v1/entries/example.com/00/code"),
        (Method::POST, "/v1/entries/example.com/00/derive"),
    ];
    // A server without the passkey logic answers no CTAP request, locked or not.
    if cfg!(feature = "passkey") {
        for_an_entry.push((Method::POST, "/v1/ctap"));
    }
    for (method, path) in for_an_entry {
        let (status, body) = client.json(method.clone(), path, None).await;
        assert_eq!(status, StatusCode::LOCKED, "{method} {path}");
        assert_eq!(body["error"], "locked", "{method} {path}");
    }

    let (status, _) = client.json(Method::POST, "/v1/unlock", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        client.get("/v1/status").await,
        (StatusCode::OK, json!({"locked": false}))
    );
    let (status, entries) = client.get("/v1/entries").await;
    assert_eq!((status, entries), (StatusCode::OK, json!([])));
}

/// The CTAP side of a browser: enough to create a passkey and to log in with a PRF input.
#[cfg(feature = "passkey")]
mod browser {
    use soft_fido2_crypto::ecdh::KeyPair;
    use soft_fido2_crypto::pin_protocol::{v1, v2};
    use soft_fido2_ctap::cbor::{self, Value};

    use super::{Body, Client, Method, StatusCode};

    pub const SITE: &str = "example.com";
    pub const ML_DSA_65: i128 = -49;
    pub const ML_DSA_65_PUBLIC_KEY_LENGTH: usize = 1952;
    pub const ML_DSA_65_SIGNATURE_LENGTH: usize = 3309;

    const MAKE_CREDENTIAL: u8 = 0x01;
    const GET_ASSERTION: u8 = 0x02;
    pub const GET_INFO: u8 = 0x04;
    const CLIENT_PIN: u8 = 0x06;
    pub const RESET: u8 = 0x07;
    const GET_KEY_AGREEMENT: i128 = 2;
    const CTAP_SUCCESS: u8 = 0x00;

    pub struct NewPasskey {
        pub credential_id: Vec<u8>,
        pub public_key_and_extensions: Vec<u8>,
    }

    pub struct Login {
        pub credential_id: Vec<u8>,
        pub signature: Vec<u8>,
        pub prf_output: Vec<u8>,
    }

    fn int(value: i128) -> Value {
        Value::Integer(value)
    }

    fn text(value: &str) -> Value {
        Value::Text(value.to_owned())
    }

    fn field<'a>(map: &'a Value, key: &Value) -> &'a Value {
        let Value::Map(fields) = map else {
            panic!("not a map: {map:?}");
        };

        fields
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
            .unwrap_or_else(|| panic!("no field {key:?} in {map:?}"))
    }

    fn bytes(value: &Value) -> &[u8] {
        let Value::Bytes(bytes) = value else {
            panic!("not bytes: {value:?}");
        };

        bytes
    }

    impl Client {
        /// Sends one CTAP command as the bridge does, and returns the HTTP answer as it is.
        async fn answer_to(&self, command: u8, parameters: Option<Value>) -> (StatusCode, Vec<u8>) {
            let mut message = vec![command];
            if let Some(parameters) = parameters {
                message.extend(cbor::encode(&parameters).unwrap());
            }

            self.send(
                Method::POST,
                "/v1/ctap",
                "application/octet-stream",
                Body::from(message),
            )
            .await
        }

        /// Sends one CTAP command as the bridge does, and returns the CBOR data of the answer.
        async fn ctap(&self, command: u8, parameters: Option<Value>) -> Value {
            let (status, answer) = self.answer_to(command, parameters).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(answer[0], CTAP_SUCCESS, "the CTAP status of {command:#04x}");
            if answer.len() == 1 {
                return Value::Null;
            }

            cbor::decode(&answer[1..]).unwrap()
        }

        /// Sends one CTAP command with no parameters, and returns the CTAP status of the answer.
        pub async fn ctap_status_of(&self, command: u8) -> u8 {
            let (status, answer) = self.answer_to(command, None).await;
            assert_eq!(status, StatusCode::OK);

            answer[0]
        }

        /// Sends a login without a list of passkeys, and returns the HTTP answer as it is.
        pub async fn answer_to_login(
            &self,
            site: &str,
            user_presence: bool,
        ) -> (StatusCode, Vec<u8>) {
            let options = Value::Map(vec![(text("up"), Value::Bool(user_presence))]);
            let parameters = Value::Map(vec![
                (int(1), text(site)),
                (int(2), Value::Bytes(vec![0x11; 32])),
                (int(5), options),
            ]);

            self.answer_to(GET_ASSERTION, Some(parameters)).await
        }

        pub async fn create_passkey(&self, algorithm: i128) -> NewPasskey {
            let site = Value::Map(vec![
                (text("id"), text(SITE)),
                (text("name"), text("Example")),
            ]);
            let user = Value::Map(vec![
                (text("id"), Value::Bytes(b"user-1".to_vec())),
                (text("name"), text("alice")),
                (text("displayName"), text("Alice")),
            ]);
            let algorithms = Value::Array(vec![Value::Map(vec![
                (text("alg"), int(algorithm)),
                (text("type"), text("public-key")),
            ])]);
            let parameters = Value::Map(vec![
                (int(1), Value::Bytes(vec![0x11; 32])),
                (int(2), site),
                (int(3), user),
                (int(4), algorithms),
                (
                    int(6),
                    Value::Map(vec![(text("hmac-secret"), Value::Bool(true))]),
                ),
                (
                    int(7),
                    Value::Map(vec![
                        (text("rk"), Value::Bool(true)),
                        (text("uv"), Value::Bool(true)),
                    ]),
                ),
            ]);

            let answer = self.ctap(MAKE_CREDENTIAL, Some(parameters)).await;
            let auth_data = bytes(field(&answer, &int(2)));
            let id_end = 55 + usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));

            NewPasskey {
                credential_id: auth_data[55..id_end].to_vec(),
                public_key_and_extensions: auth_data[id_end..].to_vec(),
            }
        }

        /// Logs in on the site with one PRF input, the way a browser uses `hmac-secret`.
        pub async fn log_in(&self, prf_input: [u8; 32]) -> Login {
            let info = self.ctap(GET_INFO, None).await;
            let Value::Array(protocols) = field(&info, &int(6)) else {
                panic!("the PIN/UV protocols are no list");
            };
            let Value::Integer(protocol) = protocols[0] else {
                panic!("the PIN/UV protocol is no number");
            };

            let agreement = self
                .ctap(
                    CLIENT_PIN,
                    Some(Value::Map(vec![
                        (int(1), int(protocol)),
                        (int(2), int(GET_KEY_AGREEMENT)),
                    ])),
                )
                .await;
            let server_point = field(&agreement, &int(1));
            let mut server_public_key = vec![0x04];
            server_public_key.extend_from_slice(bytes(field(server_point, &int(-2))));
            server_public_key.extend_from_slice(bytes(field(server_point, &int(-3))));

            let own_key = KeyPair::generate().unwrap();
            let shared = own_key.shared_secret(&server_public_key).unwrap();
            let (encryption_key, hmac_key) = match protocol {
                1 => v1::derive_keys(&shared),
                2 => (
                    v2::derive_encryption_key(&shared),
                    v2::derive_hmac_key(&shared),
                ),
                other => panic!("an unknown PIN/UV protocol: {other}"),
            };
            let (salt_enc, salt_auth) = match protocol {
                1 => {
                    let salt_enc = v1::encrypt(&encryption_key, &prf_input).unwrap();
                    let salt_auth = v1::authenticate(&hmac_key, &salt_enc).to_vec();
                    (salt_enc, salt_auth)
                }
                _ => {
                    let salt_enc = v2::encrypt(&encryption_key, &prf_input).unwrap();
                    let salt_auth = v2::authenticate(&hmac_key, &salt_enc).to_vec();
                    (salt_enc, salt_auth)
                }
            };

            let (x, y) = own_key.public_key_cose();
            let own_point = Value::Map(vec![
                (int(1), int(2)),
                (int(3), int(-25)),
                (int(-1), int(1)),
                (int(-2), Value::Bytes(x.to_vec())),
                (int(-3), Value::Bytes(y.to_vec())),
            ]);
            let hmac_secret = Value::Map(vec![
                (int(1), own_point),
                (int(2), Value::Bytes(salt_enc)),
                (int(3), Value::Bytes(salt_auth)),
                (int(4), int(protocol)),
            ]);
            let parameters = Value::Map(vec![
                (int(1), text(SITE)),
                (int(2), Value::Bytes(vec![0x22; 32])),
                (int(4), Value::Map(vec![(text("hmac-secret"), hmac_secret)])),
                (
                    int(5),
                    Value::Map(vec![
                        (text("up"), Value::Bool(true)),
                        (text("uv"), Value::Bool(true)),
                    ]),
                ),
            ]);

            let answer = self.ctap(GET_ASSERTION, Some(parameters)).await;
            let auth_data = bytes(field(&answer, &int(2)));
            let extensions: Value = cbor::decode(&auth_data[37..]).unwrap();
            let sealed_output = bytes(field(&extensions, &text("hmac-secret")));
            let prf_output = match protocol {
                1 => v1::decrypt(&encryption_key, sealed_output).unwrap(),
                _ => v2::decrypt(&encryption_key, sealed_output).unwrap(),
            };

            Login {
                credential_id: bytes(field(field(&answer, &int(1)), &text("id"))).to_vec(),
                signature: bytes(field(&answer, &int(3))).to_vec(),
                prf_output,
            }
        }
    }
}

#[cfg(feature = "passkey")]
#[tokio::test]
async fn a_login_that_finds_no_passkey_gets_202_with_no_body_and_a_probe_keeps_its_answer() {
    let machine = Machine::init().await;
    let client = machine.run().await;

    let login = client.answer_to_login("no-passkey.example", true).await;
    let probe = client.answer_to_login("no-passkey.example", false).await;

    assert_eq!(login, (StatusCode::ACCEPTED, Vec::new()));
    assert_eq!(probe, (StatusCode::OK, vec![0x2e]));
}

#[cfg(feature = "passkey")]
#[tokio::test]
async fn a_passkey_gives_the_same_prf_output_after_a_restart() {
    let machine = Machine::init().await;
    let client = machine.run().await;
    let prf_input = [0x33; 32];

    let passkey = client.create_passkey(browser::ML_DSA_65).await;
    assert!(passkey.public_key_and_extensions.len() > browser::ML_DSA_65_PUBLIC_KEY_LENGTH);

    let login = client.log_in(prf_input).await;
    assert_eq!(login.credential_id, passkey.credential_id);
    assert_eq!(login.signature.len(), browser::ML_DSA_65_SIGNATURE_LENGTH);
    assert_eq!(login.prf_output.len(), 32);
    assert_ne!(client.log_in([0x44; 32]).await.prf_output, login.prf_output);

    let restarted = machine.run().await;
    let login_after_restart = restarted.log_in(prf_input).await;
    assert_eq!(login_after_restart.credential_id, passkey.credential_id);
    assert_eq!(login_after_restart.prf_output, login.prf_output);

    let (status, entries) = restarted.get("/v1/entries").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(entries.as_array().unwrap().len(), 1);
    assert_eq!(entries[0]["id"], hex::encode(&passkey.credential_id));
    assert_eq!(entries[0]["site"], browser::SITE);
    assert_eq!(entries[0]["kind"], "passkey");
    assert!(entries[0].get("secret").is_none());
    assert_eq!(
        restarted.get("/v1/entries?site=example.com").await.1,
        entries
    );
    assert_eq!(entries[0]["name"], "alice");

    let path = format!(
        "/v1/entries/example.com/{}",
        entries[0]["id"].as_str().unwrap()
    );
    let (status, entry) = restarted.get(&path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(entry["secret"]["kind"], "passkey");
    assert_eq!(entry["secret"], json!({"kind": "passkey"}));
    let id = entries[0]["id"].as_str().unwrap();
    let stored_secret = machine.stored_secret(browser::SITE, id).await;
    assert!(stored_secret["credential"].is_string());
    for use_of_another_kind in ["code", "derive"] {
        let body = json!({"context": "ssh-key", "length": 32});
        let (status, refused) = restarted
            .post(&format!("{path}/{use_of_another_kind}"), body)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(refused["error"], "wrong_kind");
    }

    let body = json!({"name": "alice at work", "secret": stored_secret});
    let (status, replaced) = restarted.json(Method::PUT, &path, Some(body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replaced["name"], "alice at work");
    assert_eq!(
        restarted.log_in(prf_input).await.prf_output,
        login.prf_output
    );

    let (status, _) = restarted.json(Method::DELETE, &path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(restarted.get("/v1/entries").await.1, json!([]));

    let body = json!({"site": browser::SITE, "name": "alice", "secret": stored_secret});
    let (status, restored) = restarted.post("/v1/entries", body).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(restored["id"], entries[0]["id"]);
    assert_eq!(
        restarted.log_in(prf_input).await.prf_output,
        login.prf_output
    );

    let not_a_credential = json!({"kind": "passkey", "credential": "oQEC/w=="});
    let body = json!({"site": browser::SITE, "name": "alice", "secret": not_a_credential});
    let (status, refused) = restarted.post("/v1/entries", body.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refused["error"], "invalid_secret");
    let (status, refused) = restarted.json(Method::PUT, &path, Some(body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refused["error"], "invalid_secret");
}

#[cfg(not(feature = "passkey"))]
#[tokio::test]
async fn a_server_without_the_passkey_logic_answers_no_ctap_request_and_takes_no_passkey() {
    let machine = Machine::init().await;
    let client = machine.run().await;
    let (_, note) = client
        .post(
            "/v1/entries",
            json!({"site": "example.com", "name": "alice", "secret": {"kind": "note", "text": "a"}}),
        )
        .await;
    let of_note = format!("/v1/entries/example.com/{}", note["id"].as_str().unwrap());
    let passkey = json!({"kind": "passkey", "credential": "oQEC/w=="});

    let (status, answer) = client
        .send(
            Method::POST,
            "/v1/ctap",
            "application/octet-stream",
            Body::from(vec![0x04]),
        )
        .await;
    let answer: Value = serde_json::from_slice(&answer).unwrap();
    assert_eq!(
        (status, &answer["error"]),
        (StatusCode::NOT_IMPLEMENTED, &json!("no_passkeys"))
    );

    for (method, path, body) in [
        (
            Method::POST,
            "/v1/entries",
            json!({"site": "example.com", "name": "alice", "secret": passkey}),
        ),
        (
            Method::PUT,
            of_note.as_str(),
            json!({"name": "alice", "secret": passkey}),
        ),
    ] {
        let (status, refused) = client.json(method.clone(), path, Some(body)).await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{method} {path}");
        assert_eq!(refused["error"], "no_passkeys", "{method} {path}");
    }
    let (_, kept) = client.get(&of_note).await;
    assert_eq!(kept["secret"]["kind"], "note");
}

/// The base32 of `12345678901234567890`, the key of the test values of RFC 4226.
const RFC_4226_KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const RFC_4226_CODES: [&str; 3] = ["755224", "287082", "359152"];
/// The base64 of 32 bytes `07`, and its derived keys from the HKDF of OpenSSL with SHA-256.
const SEED: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
const SSH_KEY: &str = "1b101b61db8eded2e82b41f1923601b9cc71b92f4e5d1bcb5ae7ea035b099f14";
const DISK_KEY: &str = "ed8e682fe22944774547a32b4fdfab4f0411c1ded177f858951f9cef7dae443b";

/// One secret of each kind that a client makes over `POST /v1/entries`, with a changed one.
fn secrets() -> Vec<(Value, Value)> {
    vec![
        (
            json!({"kind": "note", "text": "a note"}),
            json!({"kind": "note", "text": "another note"}),
        ),
        (
            json!({"kind": "api_key", "key": "sk-1"}),
            json!({"kind": "api_key", "key": "sk-2"}),
        ),
        (
            json!({"kind": "password", "username": "alice", "password": "one"}),
            json!({"kind": "password", "password": "two"}),
        ),
        (
            json!({"kind": "totp", "key": RFC_4226_KEY, "digits": 6, "period": 30, "algorithm": "sha1"}),
            json!({"kind": "totp", "key": RFC_4226_KEY, "digits": 8, "period": 60, "algorithm": "sha256"}),
        ),
        (
            json!({"kind": "hotp", "key": RFC_4226_KEY, "digits": 6, "counter": 7, "algorithm": "sha1"}),
            json!({"kind": "hotp", "key": RFC_4226_KEY, "digits": 6, "counter": 0, "algorithm": "sha1"}),
        ),
        (
            json!({"kind": "seed", "seed": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}),
            json!({"kind": "seed", "seed": SEED}),
        ),
    ]
}

fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|byte| b"0123456789abcdef".contains(&byte))
}

#[tokio::test]
async fn every_kind_goes_through_every_route_for_an_entry() {
    let machine = Machine::init().await;
    let client = machine.run().await;

    for (secret, changed) in secrets() {
        let kind = secret["kind"].as_str().unwrap().to_owned();

        let body = json!({"site": "example.com", "name": "alice", "secret": secret});
        let (status, made) = client.post("/v1/entries", body).await;
        assert_eq!(status, StatusCode::CREATED, "{kind}: {made}");
        let id = made["id"].as_str().unwrap().to_owned();
        assert!(is_hex(&id, 32), "{kind}: {id}");
        assert_eq!(made["site"], "example.com", "{kind}");
        assert_eq!(made["name"], "alice", "{kind}");
        assert_eq!(made["kind"], kind);
        assert!(made["created"].as_u64().unwrap() > 1_700_000_000, "{kind}");
        assert_eq!(made["updated"], made["created"], "{kind}");
        assert!(made.get("secret").is_none(), "{kind}");

        let path = format!("/v1/entries/example.com/{id}");
        let (status, entry) = client.get(&path).await;
        assert_eq!(status, StatusCode::OK, "{kind}");
        assert_eq!(entry["id"], id.as_str(), "{kind}");
        assert_eq!(entry["site"], "example.com", "{kind}");
        assert_eq!(entry["name"], "alice", "{kind}");
        assert_eq!(entry["secret"], secret, "{kind}");

        let (_, all) = client.get("/v1/entries").await;
        assert!(all.as_array().unwrap().contains(&made), "{kind}");
        let (_, of_site) = client.get("/v1/entries?site=example.com").await;
        assert!(of_site.as_array().unwrap().contains(&made), "{kind}");
        let (status, of_other_site) = client.get("/v1/entries?site=other.example").await;
        assert_eq!((status, of_other_site), (StatusCode::OK, json!([])));

        let body = json!({"name": "bob", "secret": changed});
        let (status, replaced) = client.json(Method::PUT, &path, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{kind}: {replaced}");
        assert_eq!(replaced["name"], "bob", "{kind}");
        assert!(replaced.get("secret").is_none(), "{kind}");
        let (_, entry) = client.get(&path).await;
        assert_eq!(entry["name"], "bob", "{kind}");
        assert_eq!(entry["secret"], changed, "{kind}");
        assert_eq!(entry["created"], made["created"], "{kind}");

        let (status, code) = client
            .json(Method::POST, &format!("{path}/code"), None)
            .await;
        match kind.as_str() {
            "totp" => {
                let code = code["code"].as_str().unwrap();
                assert_eq!(status, StatusCode::OK);
                assert!(code.len() == 8 && code.bytes().all(|byte| byte.is_ascii_digit()));
            }
            "hotp" => {
                assert_eq!(
                    (status, code),
                    (StatusCode::OK, json!({"code": RFC_4226_CODES[0]}))
                );
                let (_, next) = client
                    .json(Method::POST, &format!("{path}/code"), None)
                    .await;
                assert_eq!(next, json!({"code": RFC_4226_CODES[1]}));
                let (_, entry) = client.get(&path).await;
                assert_eq!(entry["secret"]["counter"], 2);
            }
            _ => {
                assert_eq!(status, StatusCode::BAD_REQUEST, "{kind}");
                assert_eq!(code["error"], "wrong_kind", "{kind}");
            }
        }

        let derive = format!("{path}/derive");
        let (status, derived) = client
            .post(&derive, json!({"context": "ssh-key", "length": 32}))
            .await;
        match kind.as_str() {
            "seed" => {
                assert_eq!(
                    (status, &derived),
                    (StatusCode::OK, &json!({"key": SSH_KEY}))
                );
                let (_, same) = client
                    .post(&derive, json!({"context": "ssh-key", "length": 32}))
                    .await;
                assert_eq!(same, derived);
                let (_, other) = client
                    .post(&derive, json!({"context": "disk", "length": 32}))
                    .await;
                assert_eq!(other, json!({"key": DISK_KEY}));
                let (_, short) = client
                    .post(&derive, json!({"context": "ssh-key", "length": 16}))
                    .await;
                assert_eq!(short, json!({"key": SSH_KEY[..32]}));
            }
            _ => {
                assert_eq!(status, StatusCode::BAD_REQUEST, "{kind}");
                assert_eq!(derived["error"], "wrong_kind", "{kind}");
            }
        }

        let (status, _) = client.json(Method::DELETE, &path, None).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{kind}");
        for method in [Method::GET, Method::DELETE] {
            let (status, gone) = client.json(method, &path, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{kind}");
            assert_eq!(gone["error"], "not_found", "{kind}");
        }
    }

    assert_eq!(client.get("/v1/entries").await.1, json!([]));
}

#[tokio::test]
async fn an_entry_and_a_code_take_the_time_from_the_clock_of_the_host() {
    let machine = Machine::init().await;
    let client = machine.run().await;
    let secret = json!({"kind": "totp", "key": RFC_4226_KEY, "digits": 6, "period": 30, "algorithm": "sha1"});

    machine.clock.set(59);
    let body = json!({"site": "example.com", "name": "alice", "secret": secret});
    let (_, made) = client.post("/v1/entries", body).await;
    let path = format!("/v1/entries/example.com/{}", made["id"].as_str().unwrap());
    let (_, code) = client
        .json(Method::POST, &format!("{path}/code"), None)
        .await;
    assert_eq!(
        (&made["created"], &made["updated"]),
        (&json!(59), &json!(59))
    );
    assert_eq!(code, json!({"code": RFC_4226_CODES[1]}));

    machine.clock.set(60);
    let body = json!({"name": "bob", "secret": secret});
    let (_, replaced) = client.json(Method::PUT, &path, Some(body)).await;
    let (_, code) = client
        .json(Method::POST, &format!("{path}/code"), None)
        .await;
    assert_eq!(
        (&replaced["created"], &replaced["updated"]),
        (&json!(59), &json!(60))
    );
    assert_eq!(code, json!({"code": RFC_4226_CODES[2]}));
}

#[tokio::test]
async fn a_request_that_the_server_cannot_read_gets_an_error_as_json() {
    let machine = Machine::init().await;
    let client = machine.run().await;

    let (status, body) = client
        .post("/v1/entries", json!({"site": "example.com"}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "bad_request");
    assert!(body["message"].is_string());

    let (status, body) = client.get("/v1/nothing").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "not_found");
}

#[tokio::test]
async fn an_error_for_a_body_quotes_no_value_of_the_body() {
    let machine = Machine::init().await;
    let client = machine.run().await;
    let entry = |secret: Value| json!({"site": "example.com", "name": "pin", "secret": secret});

    for (path, body, value) in [
        ("/v1/entries", entry(json!("hunter2")), "hunter2"),
        (
            "/v1/entries",
            entry(json!({"kind": "note", "text": 271828})),
            "271828",
        ),
        ("/v1/unlock", json!("the pin"), "the pin"),
        ("/v1/unlock", json!({"pin": 271828}), "271828"),
    ] {
        let (status, answer) = client.post(path, body).await;
        let message = answer["message"].as_str().unwrap();

        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {message}");
        assert_eq!(answer["error"], "bad_request", "{path}: {message}");
        assert!(!message.contains(value), "{path}: {message}");
    }

    let no_kind = entry(json!({"text": "hunter2"}));
    let (_, answer) = client.post("/v1/entries", no_kind).await;
    let message = answer["message"].as_str().unwrap();
    assert!(message.contains("missing field `kind`"), "{message}");
}

#[tokio::test]
async fn the_generator_makes_a_value_from_every_recipe_and_stores_nothing() {
    let machine = Machine::init().await;
    let client = machine.run().await;
    let is_made = |value: &Value, check: fn(&str) -> bool| check(value["value"].as_str().unwrap());

    let recipe = json!({"recipe": "characters", "length": 24, "sets": ["lowercase", "digits"]});
    let (status, characters) = client.post("/v1/generate", recipe.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(is_made(&characters, |value| value.len() == 24
        && value.bytes().all(
            |byte| byte.is_ascii_lowercase() || byte.is_ascii_digit()
        )));
    assert_ne!(client.post("/v1/generate", recipe).await.1, characters);

    let recipe = json!({"recipe": "pronounceable", "length": 10});
    let (status, word) = client.post("/v1/generate", recipe).await;
    assert_eq!(status, StatusCode::OK);
    assert!(is_made(&word, |value| value.len() == 10
        && value.bytes().all(|byte| byte.is_ascii_lowercase())));

    let recipe = json!({"recipe": "mask", "mask": "id-?d?d?d"});
    let (status, masked) = client.post("/v1/generate", recipe).await;
    assert_eq!(status, StatusCode::OK);
    assert!(is_made(&masked, |value| value.len() == 6
        && value.starts_with("id-")
        && value[3..].bytes().all(|byte| byte.is_ascii_digit())));

    let recipe = json!({"recipe": "phrase", "words": 4, "separator": " "});
    let (status, phrase) = client.post("/v1/generate", recipe).await;
    assert_eq!(status, StatusCode::OK);
    assert!(is_made(&phrase, |value| value.split(' ').count() == 4));

    let recipe = json!({"recipe": "bip39", "words": 12});
    let (status, mnemonic) = client.post("/v1/generate", recipe).await;
    assert_eq!(status, StatusCode::OK);
    assert!(is_made(&mnemonic, |value| value.split(' ').count() == 12));

    let (status, uuid) = client.post("/v1/generate", json!({"recipe": "uuid"})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(is_made(&uuid, |value| value.len() == 36
        && value.as_bytes()[14] == b'4'));

    let recipe = json!({"recipe": "bip39", "words": 13});
    let (status, refused) = client.post("/v1/generate", recipe).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refused["error"], "invalid_recipe");

    client.json(Method::POST, "/v1/lock", None).await;
    let (status, _) = client.post("/v1/generate", json!({"recipe": "uuid"})).await;
    assert_eq!(status, StatusCode::OK, "the generator needs no entry");
    client.json(Method::POST, "/v1/unlock", None).await;
    assert_eq!(client.get("/v1/entries").await.1, json!([]));
}

#[tokio::test]
async fn a_vault_with_a_pin_unlocks_only_with_the_pin() {
    let machine = Machine::init_with(Some(PIN)).await;
    let unsealed = UnsealedServerKey::unseal(&Plain, &machine.sealed_server_key).unwrap();
    assert!(unsealed.has_pin());
    let (_, client) = machine.server(None);

    let (status, body) = client.json(Method::POST, "/v1/unlock", None).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("pin_needed"))
    );
    let wrong = json!({"pin": "4321"});
    let (status, body) = client.json(Method::POST, "/v1/unlock", Some(wrong)).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("wrong_pin"))
    );
    assert_eq!(
        client.get("/v1/status").await,
        (StatusCode::OK, json!({"locked": true}))
    );

    let right = json!({"pin": PIN});
    let (status, _) = client.json(Method::POST, "/v1/unlock", Some(right)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        client.get("/v1/status").await,
        (StatusCode::OK, json!({"locked": false}))
    );
}

#[tokio::test]
async fn a_pin_under_4_characters_makes_no_vault() {
    let storage = kessl_core::vault::storage_from_url("memory:///", []).unwrap();

    let short = kessl_server::init(storage.clone(), &Plain, Some("äöü")).await;
    assert!(matches!(short, Err(Error::ShortPin)));

    let of_4_characters = kessl_server::init(storage, &Plain, Some("äöü1")).await;
    assert!(of_4_characters.is_ok(), "the first init made no vault");
}

/// An unlocked server with an idle time of half an hour, on a vault with a PIN.
async fn unlocked_with_an_idle_lock() -> (Machine, Server, Client) {
    let machine = Machine::init_with(Some(PIN)).await;
    let (server, client) = machine.server(Some(Duration::from_secs(HALF_AN_HOUR)));
    server.unlock(Some(PIN)).await.unwrap();

    (machine, server, client)
}

impl Client {
    /// The time at which the server locks itself, as the status says it.
    async fn locks_at(&self) -> Option<u64> {
        let (status, body) = self.get("/v1/status").await;
        assert_eq!(status, StatusCode::OK);

        body["locks_at"].as_u64()
    }

    /// The same client with a client token that the server does not know.
    fn with_a_wrong_token(&self) -> Client {
        Client {
            router: self.router.clone(),
            token: Some("not-the-client-token".to_owned()),
        }
    }
}

#[tokio::test]
async fn a_server_locks_itself_after_its_idle_time_with_no_use_of_an_entry() {
    let (machine, _server, client) = unlocked_with_an_idle_lock().await;
    let clock = &machine.clock;
    let unlocked_at = clock.seconds();
    assert_eq!(
        client.get("/v1/status").await,
        (
            StatusCode::OK,
            json!({"locked": false, "locks_at": unlocked_at + HALF_AN_HOUR})
        )
    );

    clock.pass(HALF_AN_HOUR - 1);
    assert_eq!(client.get("/v1/entries").await, (StatusCode::OK, json!([])));
    let used_at = clock.seconds();
    assert_eq!(client.locks_at().await, Some(used_at + HALF_AN_HOUR));

    clock.pass(HALF_AN_HOUR - 1);
    assert_eq!(client.locks_at().await, Some(used_at + HALF_AN_HOUR));

    clock.pass(1);
    assert_eq!(
        client.get("/v1/status").await,
        (StatusCode::OK, json!({"locked": true}))
    );
    let (status, body) = client.get("/v1/entries").await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::LOCKED, &json!("locked"))
    );

    let (status, body) = client.json(Method::POST, "/v1/unlock", None).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("pin_needed"))
    );
    let right = json!({"pin": PIN});
    let (status, _) = client.post("/v1/unlock", right).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        client.locks_at().await,
        Some(clock.seconds() + HALF_AN_HOUR)
    );
    assert_eq!(client.get("/v1/entries").await, (StatusCode::OK, json!([])));
}

#[tokio::test]
async fn only_a_request_that_uses_an_entry_starts_the_idle_time_again() {
    let (machine, _server, client) = unlocked_with_an_idle_lock().await;
    let clock = &machine.clock;
    let locks_at = clock.seconds() + HALF_AN_HOUR;
    let body = json!({"context": "ssh-key", "length": 32});
    let not_an_entry = json!({"site": "example.com"});

    for (method, path, body, expected) in [
        (Method::GET, "/v1/status", None, StatusCode::OK),
        (Method::GET, "/v1/nothing", None, StatusCode::NOT_FOUND),
        (Method::POST, "/v1/unlock", None, StatusCode::NO_CONTENT),
        (
            Method::POST,
            "/v1/generate",
            Some(json!({"recipe": "uuid"})),
            StatusCode::OK,
        ),
        (
            Method::POST,
            "/v1/entries",
            Some(not_an_entry),
            StatusCode::BAD_REQUEST,
        ),
        (
            Method::GET,
            "/v1/entries/example.com/00",
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            Method::DELETE,
            "/v1/entries/example.com/00",
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            Method::POST,
            "/v1/entries/example.com/00/code",
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            Method::POST,
            "/v1/entries/example.com/00/derive",
            Some(body.clone()),
            StatusCode::NOT_FOUND,
        ),
    ] {
        clock.pass(60);
        let (status, _) = client.json(method.clone(), path, body).await;
        assert_eq!(status, expected, "{method} {path}");
        assert_eq!(client.locks_at().await, Some(locks_at), "{method} {path}");
    }

    clock.pass(60);
    let stranger = client.with_a_wrong_token();
    assert_eq!(
        stranger.get("/v1/entries").await.0,
        StatusCode::UNAUTHORIZED
    );
    #[cfg(feature = "passkey")]
    {
        assert_eq!(client.ctap_status_of(browser::GET_INFO).await, 0x00);
        assert_eq!(client.ctap_status_of(browser::RESET).await, 0x27);
        let silence = client.answer_to_login("no-passkey.example", true).await;
        assert_eq!(silence, (StatusCode::ACCEPTED, Vec::new()));
        let probe = client.answer_to_login("no-passkey.example", false).await;
        assert_eq!(probe, (StatusCode::OK, vec![0x2e]));
    }
    assert_eq!(client.locks_at().await, Some(locks_at));

    let hotp = json!({"kind": "hotp", "key": RFC_4226_KEY, "digits": 6, "counter": 0, "algorithm": "sha1"});
    let seed = json!({"kind": "seed", "seed": SEED});
    let mut paths = Vec::new();
    for secret in [hotp, seed] {
        clock.pass(60);
        let entry = json!({"site": "example.com", "name": "alice", "secret": secret});
        let (status, made) = client.post("/v1/entries", entry.clone()).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(
            client.locks_at().await,
            Some(clock.seconds() + HALF_AN_HOUR)
        );

        paths.push(format!(
            "/v1/entries/example.com/{}",
            made["id"].as_str().unwrap()
        ));
    }
    let [hotp, seed] = paths.as_slice() else {
        panic!("two entries");
    };
    let replacement = json!({"name": "bob", "secret": {"kind": "seed", "seed": SEED}});

    for (method, path, body, expected) in [
        (Method::GET, "/v1/entries".to_owned(), None, StatusCode::OK),
        (
            Method::GET,
            "/v1/entries?site=other.example".to_owned(),
            None,
            StatusCode::OK,
        ),
        (Method::GET, hotp.clone(), None, StatusCode::OK),
        (Method::POST, format!("{hotp}/code"), None, StatusCode::OK),
        (
            Method::POST,
            format!("{seed}/derive"),
            Some(body),
            StatusCode::OK,
        ),
        (Method::PUT, seed.clone(), Some(replacement), StatusCode::OK),
        (Method::DELETE, hotp.clone(), None, StatusCode::NO_CONTENT),
    ] {
        clock.pass(60);
        let (status, _) = client.json(method.clone(), &path, body).await;
        assert_eq!(status, expected, "{method} {path}");
        assert_eq!(
            client.locks_at().await,
            Some(clock.seconds() + HALF_AN_HOUR),
            "{method} {path}"
        );
    }

    #[cfg(feature = "passkey")]
    {
        clock.pass(60);
        client.create_passkey(browser::ML_DSA_65).await;
        assert_eq!(
            client.locks_at().await,
            Some(clock.seconds() + HALF_AN_HOUR)
        );
        clock.pass(60);
        client.log_in([0x33; 32]).await;
        assert_eq!(
            client.locks_at().await,
            Some(clock.seconds() + HALF_AN_HOUR)
        );
    }
}

#[tokio::test]
async fn an_idle_server_locks_at_the_next_request_or_when_its_host_looks() {
    let (machine, server, client) = unlocked_with_an_idle_lock().await;
    let clock = &machine.clock;

    clock.pass(HALF_AN_HOUR - 1);
    assert!(!server.lock_if_idle().await);
    clock.pass(1);
    assert!(!server.is_locked().await, "nothing looked yet");
    let stranger = client.with_a_wrong_token();
    assert_eq!(
        stranger.get("/v1/nothing").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert!(server.is_locked().await, "a refused request looks too");

    server.unlock(Some(PIN)).await.unwrap();
    clock.pass(HALF_AN_HOUR);
    assert!(server.lock_if_idle().await);
    assert!(server.is_locked().await);
    assert!(
        !server.lock_if_idle().await,
        "a locked server stays as it is"
    );
}

#[tokio::test]
async fn a_server_with_no_idle_time_and_a_vault_with_no_pin_have_no_idle_lock() {
    let no_pin = Machine::init().await;
    let (machine_alone, of_machine_alone) = no_pin.server(Some(Duration::from_secs(HALF_AN_HOUR)));
    machine_alone.unlock(None).await.unwrap();
    let with_pin = Machine::init_with(Some(PIN)).await;
    let (no_idle_time, of_no_idle_time) = with_pin.server(None);
    no_idle_time.unlock(Some(PIN)).await.unwrap();

    for (machine, server, client) in [
        (&no_pin, &machine_alone, &of_machine_alone),
        (&with_pin, &no_idle_time, &of_no_idle_time),
    ] {
        let unlocked = (StatusCode::OK, json!({"locked": false}));
        assert_eq!(client.get("/v1/status").await, unlocked);

        machine.clock.pass(365 * 24 * 60 * 60);
        assert!(!server.lock_if_idle().await);
        assert_eq!(client.get("/v1/status").await, unlocked);
        assert_eq!(client.get("/v1/entries").await, (StatusCode::OK, json!([])));
    }
}

#[tokio::test]
async fn a_server_stays_unlocked_until_its_whole_idle_time_is_over() {
    let machine = Machine::init_with(Some(PIN)).await;
    let (server, _client) = machine.server(Some(Duration::from_secs(1)));
    let clock = &machine.clock;

    clock.pass_millis(900);
    server.unlock(Some(PIN)).await.unwrap();
    clock.pass_millis(200);
    assert!(!server.lock_if_idle().await, "0.2 seconds after the unlock");
    clock.pass_millis(799);
    assert!(
        !server.lock_if_idle().await,
        "0.999 seconds after the unlock"
    );

    clock.pass_millis(1);
    assert!(server.lock_if_idle().await, "one second after the unlock");
}

fn note(name: &str) -> Value {
    json!({"site": "example.com", "name": name, "secret": {"kind": "note", "text": "a note"}})
}

/// What the command `add-server` does on the machine of a server that holds the vault.
async fn add_server(machine: &Machine, recipient: &str) {
    let server_key = kessl_server::open_server_key(&Plain, &machine.sealed_server_key, None);
    let vault: Vault = Vault::open(machine.storage.clone(), &server_key.unwrap())
        .await
        .unwrap();

    vault.add_recipient(recipient).await.unwrap();
}

#[tokio::test]
async fn a_second_server_serves_the_vault_after_the_first_gives_its_server_key_a_slot() {
    let first = Machine::init().await;
    let first_client = first.run().await;
    let (_, before) = first_client.post("/v1/entries", note("before")).await;

    let joined = kessl_server::join(&Plain, None).unwrap();
    let second = Machine {
        storage: first.storage.clone(),
        sealed_server_key: joined.sealed_server_key,
        token: first.token.clone(),
        clock: first.clock.clone(),
    };
    let (no_slot, _) = second.server(None);
    let unlocked = no_slot.unlock(None).await;
    assert!(matches!(
        unlocked,
        Err(kessl_server::Error::Vault(kessl_core::vault::Error::NoSlot))
    ));

    add_server(&first, &joined.recipient).await;
    let (status, after) = first_client.post("/v1/entries", note("after")).await;
    assert_eq!(status, StatusCode::CREATED, "the first server did not stop");

    let second_client = second.run().await;
    let (status, listed) = second_client.get("/v1/entries").await;
    let mut names: Vec<&str> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(names, ["after", "before"]);
    for entry in [&before, &after] {
        let path = format!("/v1/entries/example.com/{}", entry["id"].as_str().unwrap());
        let (status, got) = second_client.get(&path).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(got["secret"]["text"], "a note");
    }

    let (status, _) = second_client
        .post("/v1/entries", note("of the second"))
        .await;
    let (_, listed) = first_client.get("/v1/entries").await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(listed.as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn a_second_server_has_a_server_key_of_its_own() {
    let first = Machine::init().await;
    let joined = kessl_server::join(&Plain, Some("1234")).unwrap();

    let unsealed = UnsealedServerKey::unseal(&Plain, &joined.sealed_server_key).unwrap();
    assert!(unsealed.has_pin());
    let server_key = unsealed.open(Some("1234")).unwrap();
    assert_eq!(server_key.recipient(), joined.recipient);
    assert!(joined.recipient.starts_with("age1pq1"));

    let first_key = kessl_server::open_server_key(&Plain, &first.sealed_server_key, None).unwrap();
    assert_ne!(server_key.to_text(), first_key.to_text());
}

/// A protection that cannot seal, as a machine with no TPM.
struct NoSeal;

impl KeyProtection for NoSeal {
    fn seal(&self, _: &[u8]) -> io::Result<Vec<u8>> {
        Err(io::Error::other("this machine seals nothing"))
    }

    fn unseal(&self, sealed: &[u8]) -> io::Result<Vec<u8>> {
        Ok(sealed.to_vec())
    }
}

/// The recovery key of a new machine as the opener of a recovery.
fn recovery(text: &str) -> Opener {
    Opener::RecoveryKey {
        key: KeyPair::from_text(text).unwrap(),
        replaces: None,
    }
}

#[tokio::test]
async fn a_recovery_and_a_rotation_give_a_new_server_key_and_the_old_one_opens_nothing() {
    let storage = kessl_core::vault::storage_from_url("memory:///", []).unwrap();
    let made = kessl_server::init(storage.clone(), &Plain, None)
        .await
        .unwrap();
    let clock = Arc::new(TestClock(AtomicU64::new(NOW * 1000)));
    let clients = Clients::new(storage.clone(), clock.clone());
    let pairing_code = clients
        .pairing_code("test", ClientAccess::Full)
        .await
        .unwrap();
    let token = clients.pair(&pairing_code.code).await.unwrap().token;
    let old = Machine {
        storage: storage.clone(),
        sealed_server_key: made.sealed_server_key,
        token,
        clock,
    };
    let note = json!({"site": "example.com", "name": "todo", "secret": {"kind": "note", "text": "a note"}});
    let (_, entry) = old.run().await.post("/v1/entries", note).await;

    let new_key = KeyPair::generate();
    let opener = recovery(&made.recovery_key);
    let not_sealed =
        kessl_server::replace_server_key(storage.clone(), &NoSeal, opener, &new_key, None).await;
    assert!(matches!(not_sealed, Err(Error::Protection(_))));
    let opener = recovery(&made.recovery_key);
    let short_pin =
        kessl_server::replace_server_key(storage.clone(), &Plain, opener, &new_key, Some("123"))
            .await;
    assert!(matches!(short_pin, Err(Error::ShortPin)));
    assert_eq!(old.run().await.get("/v1/entries").await.1, json!([entry]));

    let opener = recovery(&made.recovery_key);
    let recovered =
        kessl_server::replace_server_key(storage.clone(), &Plain, opener, &new_key, Some(PIN))
            .await
            .unwrap();

    let recovered = Machine {
        storage: storage.clone(),
        sealed_server_key: recovered.sealed_server_key,
        // The paired clients stay, because the storage keeps them.
        token: old.token.clone(),
        clock: old.clock.clone(),
    };
    let (server, client) = recovered.server(None);
    assert!(matches!(server.unlock(None).await, Err(Error::PinNeeded)));
    server.unlock(Some(PIN)).await.unwrap();
    assert_eq!(client.get("/v1/entries").await.1, json!([entry]));
    let (shut_out, _) = old.server(None);
    assert!(matches!(
        shut_out.unlock(None).await,
        Err(Error::Vault(kessl_core::vault::Error::NoSlot))
    ));

    let rotated_key = KeyPair::generate();
    let opener = Opener::ServerKey(new_key);
    let rotated = kessl_server::replace_server_key(storage, &Plain, opener, &rotated_key, None)
        .await
        .unwrap();
    let rotated = Machine {
        storage: recovered.storage.clone(),
        sealed_server_key: rotated.sealed_server_key,
        token: old.token.clone(),
        clock: recovered.clock.clone(),
    };
    assert_eq!(
        rotated.run().await.get("/v1/entries").await.1,
        json!([entry])
    );
    let (shut_out, _) = recovered.server(None);
    assert!(matches!(
        shut_out.unlock(Some(PIN)).await,
        Err(Error::Vault(kessl_core::vault::Error::NoSlot))
    ));
}

#[tokio::test]
async fn a_text_that_is_no_recovery_key_of_the_vault_recovers_nothing() {
    let machine = Machine::init().await;
    let other_key = KeyPair::generate().to_text();
    let new_key = KeyPair::generate();

    let wrong_key = kessl_server::replace_server_key(
        machine.storage.clone(),
        &Plain,
        recovery(&other_key),
        &new_key,
        None,
    )
    .await;

    assert!(matches!(
        wrong_key,
        Err(Error::Vault(kessl_core::vault::Error::NoSlot))
    ));
    assert_eq!(machine.run().await.get("/v1/entries").await.1, json!([]));
}
