//! The paired clients of a server, through the router in process: the pairing codes, the client
//! tokens, the two accesses, and what a locked server does.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use futures_util::TryStreamExt;
use kessl_core::vault::Storage;
use kessl_server::{ClientAccess, Clients, Clock, KeyProtection, Server, Via};
use object_store::{ObjectMeta, ObjectStoreExt};
use serde_json::{Value, json};
use tower::ServiceExt;

/// The CTAP request `getInfo`.
const GET_INFO: u8 = 0x04;

/// The time of the clock when a test sets no other, in seconds since the Unix epoch.
const NOW: u64 = 1_766_188_800;

/// The seconds that a pairing code works.
const TEN_MINUTES: u64 = 600;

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

/// The clock of a test: the time that the test set.
struct TestClock(AtomicU64);

impl TestClock {
    fn set(&self, now: u64) {
        self.0.store(now, Ordering::Relaxed);
    }
}

impl Clock for TestClock {
    fn now(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::Relaxed))
    }
}

/// One machine: a storage, a clock, and what `init` leaves for the server.
struct Machine {
    storage: Storage,
    sealed_server_key: Vec<u8>,
    clock: Arc<TestClock>,
}

impl Machine {
    async fn init() -> Self {
        let storage = kessl_core::vault::storage_from_url("memory:///", []).unwrap();
        let made = kessl_server::init(storage.clone(), &Plain, None)
            .await
            .unwrap();

        Self {
            storage,
            sealed_server_key: made.sealed_server_key,
            clock: Arc::new(TestClock(AtomicU64::new(NOW))),
        }
    }

    /// The clients as `kessl server clients` reaches them: on the storage, with no
    /// server.
    fn user(&self) -> Clients {
        Clients::new(self.storage.clone(), self.clock.clone())
    }

    /// Builds the whole server state again on the same storage, as `run` does after a restart,
    /// and unlocks it.
    async fn run(&self) -> Router {
        self.run_via(Via::Socket).await
    }

    /// The same as `run`, with the router of one listener: the socket, or the network.
    async fn run_via(&self, via: Via) -> Router {
        let server = Server::new(
            self.storage.clone(),
            Arc::new(Plain),
            self.clock.clone(),
            None,
            self.sealed_server_key.clone(),
            None,
        );
        server.unlock(None).await.unwrap();

        server.router(via)
    }

    /// A new client that `kessl server clients` paired, on this router.
    async fn paired(&self, router: &Router, name: &str, access: ClientAccess) -> Client {
        let made = self.user().pairing_code(name, access).await.unwrap();
        let paired = self.user().pair(&made.code).await.unwrap();

        Client {
            router: router.clone(),
            token: Some(paired.token),
        }
    }

    /// Every file of the clients, as the storage holds it.
    async fn client_files(&self) -> Vec<String> {
        let folder = "clients".into();
        let files: Vec<ObjectMeta> = self
            .storage
            .list(Some(&folder))
            .try_collect()
            .await
            .unwrap();

        let mut texts = Vec::new();
        for file in files {
            let bytes = self.storage.get(&file.location).await.unwrap();
            texts.push(String::from_utf8(bytes.bytes().await.unwrap().to_vec()).unwrap());
        }

        texts
    }
}

struct Client {
    router: Router,
    token: Option<String>,
}

impl Client {
    /// A client that sends no client token.
    fn not_paired(router: &Router) -> Self {
        Self {
            router: router.clone(),
            token: None,
        }
    }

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

    /// Sends a pairing code, and becomes the client that the code pairs.
    async fn pair(&mut self, code: &Value) -> Value {
        self.pair_with(json!({"code": code})).await
    }

    /// Sends a request of pairing, and becomes the client that it pairs.
    async fn pair_with(&mut self, request: Value) -> Value {
        let (status, paired) = self.post("/v1/pair", request).await;
        assert_eq!(status, StatusCode::OK, "{paired}");
        self.token = Some(paired["token"].as_str().unwrap().to_owned());

        paired
    }
}

fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|byte| b"0123456789abcdef".contains(&byte))
}

#[tokio::test]
async fn a_pairing_code_pairs_one_client_once_and_the_storage_keeps_no_code_and_no_token() {
    let machine = Machine::init().await;
    let router = machine.run().await;
    let user = machine.paired(&router, "laptop", ClientAccess::Full).await;

    let new = json!({"name": "phone", "access": "sign"});
    let (status, made) = user.post("/v1/clients", new).await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let id = made["id"].as_str().unwrap();
    let code = made["code"].as_str().unwrap();
    assert!(is_hex(id, 16), "{id}");
    assert!(is_hex(code, 48) && code.starts_with(id), "{code}");
    assert_eq!(
        made,
        json!({
            "id": id,
            "name": "phone",
            "access": "sign",
            "paired": null,
            "expires": NOW + TEN_MINUTES,
            "code": code,
        })
    );
    let (_, listed) = user.get("/v1/clients").await;
    assert_eq!(listed[1]["id"], id, "{listed}");
    assert_eq!(listed[1]["paired"], Value::Null, "{listed}");

    machine.clock.set(NOW + 60);
    let mut phone = Client::not_paired(&router);
    let paired = phone.pair(&made["code"]).await;
    let token = paired["token"].as_str().unwrap();
    assert!(is_hex(token, 80) && token.starts_with(id), "{token}");
    assert_eq!(
        paired,
        json!({
            "id": id,
            "name": "phone",
            "access": "sign",
            "paired": NOW + 60,
            "expires": null,
            "token": token,
        })
    );
    assert_eq!(
        phone.get("/v1/status").await,
        (StatusCode::OK, json!({"locked": false}))
    );

    let again = Client::not_paired(&router);
    let (status, body) = again.post("/v1/pair", json!({"code": code})).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("wrong_code")),
        "a pairing code works once"
    );

    let (_, listed) = user.get("/v1/clients").await;
    let names: Vec<&Value> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|c| &c["name"])
        .collect();
    assert_eq!(names, ["laptop", "phone"]);
    assert_eq!(listed[1]["paired"], NOW + 60, "{listed}");
    assert_eq!(listed[1].get("token"), None, "{listed}");

    let files = machine.client_files().await;
    assert_eq!(files.len(), 2);
    for file in files {
        assert!(!file.contains(token) && !file.contains(code), "{file}");
        assert!(file.contains("token_hash"), "{file}");
    }
}

#[tokio::test]
async fn a_pairing_code_ends_after_ten_minutes() {
    let machine = Machine::init().await;
    let router = machine.run().await;
    let user = machine.paired(&router, "laptop", ClientAccess::Full).await;
    let new = json!({"name": "phone", "access": "full"});

    let (_, late) = user.post("/v1/clients", new.clone()).await;
    machine.clock.set(NOW + TEN_MINUTES);
    let (status, body) = Client::not_paired(&router)
        .post("/v1/pair", json!({"code": late["code"]}))
        .await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("wrong_code"))
    );
    let (_, listed) = user.get("/v1/clients").await;
    assert_eq!(listed.as_array().unwrap().len(), 1, "{listed}");

    let (_, in_time) = user.post("/v1/clients", new).await;
    assert_eq!(
        machine.client_files().await.len(),
        2,
        "a new pairing code removes the file of the one that ended"
    );
    machine.clock.set(NOW + 2 * TEN_MINUTES - 1);
    let paired = Client::not_paired(&router).pair(&in_time["code"]).await;
    assert_eq!(paired["name"], "phone");
}

#[tokio::test]
async fn a_wrong_pairing_code_pairs_no_client() {
    let machine = Machine::init().await;
    let router = machine.run().await;
    let user = machine.paired(&router, "laptop", ClientAccess::Full).await;
    let (_, made) = user
        .post("/v1/clients", json!({"name": "phone", "access": "full"}))
        .await;
    let code = made["code"].as_str().unwrap();
    let other_secret = format!("{}{}", &code[..16], "0".repeat(32));
    let token_of_the_user = user.token.clone().unwrap();
    let new = Client::not_paired(&router);

    for wrong in [
        "",
        "ä",
        "no-pairing-code",
        "../../vault/meta.age",
        &code[..47],
        &"0".repeat(48),
        other_secret.as_str(),
        token_of_the_user.as_str(),
    ] {
        let (status, body) = new.post("/v1/pair", json!({"code": wrong})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{wrong:?}");
        assert_eq!(body["error"], "wrong_code", "{wrong:?}");
    }
    let (status, body) = new.post("/v1/pair", json!({})).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("bad_request"))
    );

    let paired = Client::not_paired(&router).pair(&made["code"]).await;
    assert_eq!(
        paired["id"], made["id"],
        "a wrong code ends no pairing code"
    );
}

#[tokio::test]
async fn a_request_with_no_client_token_gets_401_on_every_route_but_the_one_that_pairs() {
    let machine = Machine::init().await;
    let router = machine.run().await;
    let user = machine.paired(&router, "laptop", ClientAccess::Full).await;
    let (_, waiting) = user
        .post("/v1/clients", json!({"name": "phone", "access": "full"}))
        .await;
    let of_a_client = format!("/v1/clients/{}", waiting["id"].as_str().unwrap());

    for token in [None, Some("no-client-token"), waiting["code"].as_str()] {
        let client = Client {
            router: router.clone(),
            token: token.map(str::to_owned),
        };

        for (method, path) in [
            (Method::GET, "/v1/status"),
            (Method::POST, "/v1/lock"),
            (Method::GET, "/v1/entries"),
            (Method::POST, "/v1/ctap"),
            (Method::GET, "/v1/clients"),
            (Method::POST, "/v1/clients"),
            (Method::DELETE, of_a_client.as_str()),
            (Method::GET, "/v1/pair"),
            (Method::GET, "/v1/nothing"),
        ] {
            let (status, body) = client.json(method.clone(), path, None).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
            assert_eq!(body["error"], "unauthorized", "{method} {path}");
        }
    }
}

#[tokio::test]
async fn a_client_with_the_access_sign_is_good_for_a_ctap_request_and_a_status_request_only() {
    let machine = Machine::init().await;
    let router = machine.run().await;
    let user = machine.paired(&router, "laptop", ClientAccess::Full).await;
    let bridge = machine.paired(&router, "bridge", ClientAccess::Sign).await;
    let secret = json!({"kind": "note", "text": "a note"});
    let note = json!({"site": "example.com", "name": "todo", "secret": secret});
    let (_, entry) = user.post("/v1/entries", note).await;
    let of_entry = format!("/v1/entries/example.com/{}", entry["id"].as_str().unwrap());
    let code = format!("{of_entry}/code");
    let derive = format!("{of_entry}/derive");
    let (_, listed) = user.get("/v1/clients").await;
    let of_the_user = format!("/v1/clients/{}", listed[1]["id"].as_str().unwrap());

    assert_eq!(
        bridge.get("/v1/status").await,
        (StatusCode::OK, json!({"locked": false}))
    );
    let (status, answer) = bridge
        .send(
            Method::POST,
            "/v1/ctap",
            "application/octet-stream",
            Body::from(vec![GET_INFO]),
        )
        .await;
    // A server without the passkey logic answers no CTAP request, and the access `sign` gets past
    // the check of the token to that answer.
    match cfg!(feature = "passkey") {
        true => assert_eq!((status, answer[0]), (StatusCode::OK, 0x00)),
        false => assert_eq!(status, StatusCode::NOT_IMPLEMENTED),
    }

    for (method, path) in [
        (Method::POST, "/v1/lock"),
        (Method::POST, "/v1/unlock"),
        (Method::GET, "/v1/entries"),
        (Method::GET, "/v1/entries?site=example.com"),
        (Method::POST, "/v1/entries"),
        (Method::GET, of_entry.as_str()),
        (Method::PUT, of_entry.as_str()),
        (Method::DELETE, of_entry.as_str()),
        (Method::POST, code.as_str()),
        (Method::POST, derive.as_str()),
        (Method::POST, "/v1/generate"),
        (Method::GET, "/v1/clients"),
        (Method::POST, "/v1/clients"),
        (Method::DELETE, of_the_user.as_str()),
        (Method::GET, "/v1/ctap"),
        (Method::POST, "/v1/status"),
        (Method::GET, "/v1/nothing"),
    ] {
        let (status, body) = bridge.json(method.clone(), path, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
        assert_eq!(body["error"], "unauthorized", "{method} {path}");
    }

    assert_eq!(
        user.get("/v1/status").await,
        (StatusCode::OK, json!({"locked": false})),
        "the access `sign` locks no server and removes no client"
    );
    let (status, kept) = user.get(&of_entry).await;
    assert_eq!(
        (status, &kept["secret"]["text"]),
        (StatusCode::OK, &json!("a note")),
        "a refused request changes no entry"
    );
}

#[tokio::test]
async fn a_removed_client_stops_working_at_once() {
    let machine = Machine::init().await;
    let router = machine.run().await;
    let user = machine.paired(&router, "laptop", ClientAccess::Full).await;
    let phone = machine.paired(&router, "phone", ClientAccess::Full).await;
    let tablet = machine.paired(&router, "tablet", ClientAccess::Sign).await;
    let (_, waiting) = user
        .post("/v1/clients", json!({"name": "watch", "access": "sign"}))
        .await;
    let (_, listed) = user.get("/v1/clients").await;
    let id_of = |name: &str| {
        let clients = listed.as_array().unwrap();
        let client = clients.iter().find(|client| client["name"] == name);

        client.unwrap()["id"].as_str().unwrap().to_owned()
    };

    let of_the_phone = format!("/v1/clients/{}", id_of("phone"));
    let (status, _) = user.json(Method::DELETE, &of_the_phone, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = phone.get("/v1/status").await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("unauthorized"))
    );
    let (status, body) = user.json(Method::DELETE, &of_the_phone, None).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::NOT_FOUND, &json!("not_found"))
    );
    let (status, body) = user.json(Method::DELETE, "/v1/clients/phone", None).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::NOT_FOUND, &json!("not_found"))
    );

    machine.user().remove(&id_of("tablet")).await.unwrap();
    let (status, _) = tablet.get("/v1/status").await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the server takes a client that `kessl server clients` removed at once"
    );

    let of_the_watch = format!("/v1/clients/{}", id_of("watch"));
    let (status, _) = user.json(Method::DELETE, &of_the_watch, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = Client::not_paired(&router)
        .post("/v1/pair", json!({"code": waiting["code"]}))
        .await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("wrong_code")),
        "a removed pairing code pairs no client"
    );

    let (status, listed) = user.get("/v1/clients").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed.as_array().unwrap().len(), 1, "{listed}");
    assert_eq!(listed[0]["name"], "laptop");
}

#[tokio::test]
async fn a_locked_server_knows_its_clients_and_pairs_a_new_one_but_a_client_changes_none() {
    let machine = Machine::init().await;
    let router = machine.run().await;
    let user = machine.paired(&router, "laptop", ClientAccess::Full).await;
    let (_, listed) = user.get("/v1/clients").await;
    let of_the_user = format!("/v1/clients/{}", listed[0]["id"].as_str().unwrap());

    let (status, _) = user.json(Method::POST, "/v1/lock", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        user.get("/v1/status").await,
        (StatusCode::OK, json!({"locked": true}))
    );
    for (method, path) in [
        (Method::GET, "/v1/clients"),
        (Method::POST, "/v1/clients"),
        (Method::DELETE, of_the_user.as_str()),
    ] {
        let (status, body) = user.json(method.clone(), path, None).await;
        assert_eq!(status, StatusCode::LOCKED, "{method} {path}");
        assert_eq!(body["error"], "locked", "{method} {path}");
    }

    let made = machine
        .user()
        .pairing_code("phone", ClientAccess::Full)
        .await
        .unwrap();
    let mut phone = Client::not_paired(&router);
    phone.pair(&json!(made.code)).await;
    assert_eq!(
        phone.get("/v1/status").await,
        (StatusCode::OK, json!({"locked": true}))
    );
    let (status, _) = phone.json(Method::POST, "/v1/unlock", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, listed) = phone.get("/v1/clients").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed.as_array().unwrap().len(), 2, "{listed}");
}

#[tokio::test]
async fn a_server_keeps_its_clients_after_a_restart() {
    let machine = Machine::init().await;
    let router = machine.run().await;
    let user = machine.paired(&router, "laptop", ClientAccess::Full).await;
    let (_, before) = user.get("/v1/clients").await;

    let restarted = Client {
        router: machine.run().await,
        token: user.token.clone(),
    };

    let (status, after) = restarted.get("/v1/clients").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(after, before);
}

#[tokio::test]
async fn a_client_name_has_from_1_to_64_characters_and_no_control_character() {
    let machine = Machine::init().await;
    let router = machine.run().await;
    let user = machine.paired(&router, "laptop", ClientAccess::Full).await;
    let longest = "ä".repeat(64);
    let too_long = "a".repeat(65);

    for name in ["", "a\nb", "a\u{1b}[2J", too_long.as_str()] {
        let new = json!({"name": name, "access": "full"});
        let (status, body) = user.post("/v1/clients", new).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name:?}");
        assert_eq!(body["error"], "invalid_name", "{name:?}");
    }
    for access in ["", "admin", "Full"] {
        let new = json!({"name": "phone", "access": access});
        let (status, body) = user.post("/v1/clients", new).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{access:?}");
        assert_eq!(body["error"], "bad_request", "{access:?}");
    }
    assert_eq!(machine.client_files().await.len(), 1);

    for name in ["my phone", "laptop", longest.as_str()] {
        let new = json!({"name": name, "access": "sign"});
        let (status, made) = user.post("/v1/clients", new).await;
        assert_eq!(status, StatusCode::CREATED, "{name:?}");
        assert_eq!(made["name"], name);
    }
}

#[tokio::test]
async fn a_client_pairs_itself_with_no_code_over_the_socket_and_never_over_the_network() {
    let machine = Machine::init().await;
    let over_the_socket = machine.run_via(Via::Socket).await;
    let over_the_network = machine.run_via(Via::Network).await;
    let itself = json!({"name": "kessl", "access": "full"});

    let refused = Client::not_paired(&over_the_network);
    let (status, body) = refused.post("/v1/pair", itself.clone()).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("wrong_code"))
    );
    assert!(machine.client_files().await.is_empty());

    let mut kessl = Client::not_paired(&over_the_socket);
    let paired = kessl.pair_with(itself).await;
    assert_eq!(
        (&paired["name"], &paired["access"], &paired["expires"]),
        (&json!("kessl"), &json!("full"), &Value::Null)
    );
    assert_eq!(
        kessl.get("/v1/status").await,
        (StatusCode::OK, json!({"locked": false}))
    );
    let on_the_network = Client {
        router: over_the_network,
        token: kessl.token.clone(),
    };
    assert_eq!(
        on_the_network.get("/v1/status").await.0,
        StatusCode::OK,
        "a client token works on every listener"
    );

    let mut bridge = Client::not_paired(&over_the_socket);
    bridge
        .pair_with(json!({"name": "kessl-bridge", "access": "sign"}))
        .await;
    let (status, _) = bridge.get("/v1/entries").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (_, listed) = kessl.get("/v1/clients").await;
    let names: Vec<&Value> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|c| &c["name"])
        .collect();
    assert_eq!(names, ["kessl", "kessl-bridge"]);

    let bad_name = json!({"name": "", "access": "full"});
    let (status, body) = Client::not_paired(&over_the_socket)
        .post("/v1/pair", bad_name)
        .await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_name"))
    );
}
