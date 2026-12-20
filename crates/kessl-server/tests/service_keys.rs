//! The service keys, through the router in process: what the owner does with the client token,
//! and what an agent gets with a service key while the server is locked.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use kessl_core::vault::{KeyPair, Storage};
use kessl_server::{
    Answer, ClientAccess, Clients, Clock, KeyProtection, Prompt, Reason, Server, Via,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

/// The key of the test values of RFC 4226, in base32.
const RFC_4226_KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/// The CTAP request `getInfo`.
const GET_INFO: u8 = 0x04;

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

/// The clock of a test, in seconds since the Unix epoch: the time that the test set.
struct TestClock(AtomicU64);

impl TestClock {
    fn pass(&self, seconds: u64) {
        self.0.fetch_add(seconds, Ordering::Relaxed);
    }
}

impl Clock for TestClock {
    fn now(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::Relaxed))
    }
}

/// A protection that never gives the server key, so its server never unlocks.
struct NeverUnseals;

impl KeyProtection for NeverUnseals {
    fn seal(&self, _: &[u8]) -> io::Result<Vec<u8>> {
        Err(io::Error::other("this machine seals nothing"))
    }

    fn unseal(&self, _: &[u8]) -> io::Result<Vec<u8>> {
        Err(io::Error::other("this machine unseals nothing"))
    }
}

/// One machine: a storage, and what `init` leaves for the server.
struct Machine {
    storage: Storage,
    sealed_server_key: Vec<u8>,
    /// The client token of a paired client with the access `full`: the owner.
    client_token: String,
    /// The client token of a paired client with the access `sign`: the bridge.
    bridge_token: String,
    recovery_key: String,
}

impl Machine {
    /// A new vault in the memory of the process.
    async fn init() -> Self {
        Self::init_in("memory:///").await
    }

    async fn init_in(storage_url: &str) -> Self {
        let storage = kessl_core::vault::storage_from_url(storage_url, []).unwrap();
        let made = kessl_server::init(storage.clone(), &Plain, None)
            .await
            .unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(1_766_188_800)));
        let clients = Clients::new(storage.clone(), clock);

        Self {
            storage,
            sealed_server_key: made.sealed_server_key,
            client_token: paired(&clients, ClientAccess::Full).await,
            bridge_token: paired(&clients, ClientAccess::Sign).await,
            recovery_key: made.recovery_key,
        }
    }

    fn server(&self, protection: Arc<dyn KeyProtection>) -> Server {
        Server::new(
            self.storage.clone(),
            protection,
            Arc::new(TestClock(AtomicU64::new(1_766_188_800))),
            None,
            self.sealed_server_key.clone(),
            None,
        )
    }

    /// An unlocked server, and the client of its owner.
    async fn unlocked(&self) -> Client {
        let server = self.server(Arc::new(Plain));
        server.unlock(None).await.unwrap();

        Client {
            router: server.router(Via::Socket),
            bearer: self.client_token.clone(),
        }
    }

    /// A server on the same storage that is locked and cannot unlock, and the client of its
    /// owner. It never holds the server key.
    async fn locked_for_good(&self) -> Client {
        let server = self.server(Arc::new(NeverUnseals));
        assert!(server.unlock(None).await.is_err());
        assert!(server.is_locked().await);

        Client {
            router: server.router(Via::Socket),
            bearer: self.client_token.clone(),
        }
    }
}

/// One client of a server: what it sends as its token or its service key.
struct Client {
    router: Router,
    bearer: String,
}

impl Client {
    /// The same server, asked with another token or with a service key.
    fn with(&self, bearer: &str) -> Self {
        Self {
            router: self.router.clone(),
            bearer: bearer.to_owned(),
        }
    }

    async fn send(&self, method: Method, path: &str, body: Body) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {}", self.bearer))
            .body(body)
            .unwrap();

        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);

        (status, value)
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        self.send(Method::GET, path, Body::empty()).await
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.send(Method::POST, path, Body::from(body.to_string()))
            .await
    }

    async fn put(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.send(Method::PUT, path, Body::from(body.to_string()))
            .await
    }

    async fn delete(&self, path: &str) -> (StatusCode, Value) {
        self.send(Method::DELETE, path, Body::empty()).await
    }

    /// Adds an entry of the site `example.com` and gives its path.
    async fn add_entry(&self, name: &str, secret: Value) -> String {
        let new = json!({"site": "example.com", "name": name, "secret": secret});
        let (status, entry) = self.post("/v1/entries", new).await;
        assert_eq!(status, StatusCode::CREATED, "{name}");

        format!("/v1/entries/example.com/{}", entry["id"].as_str().unwrap())
    }

    /// Makes a service key as the owner, and gives the key and its id.
    async fn add_service_key(&self, name: &str, access: &str) -> (String, String) {
        let new = json!({"name": name, "access": access});
        let (status, made) = self.post("/v1/service-keys", new).await;
        assert_eq!(status, StatusCode::CREATED, "{name}");

        let text = |field: &str| made[field].as_str().unwrap().to_owned();
        (text("key"), text("id"))
    }
}

fn note(text: &str) -> Value {
    json!({"kind": "note", "text": text})
}

/// The requests that no service key is good for, with the id of a service key.
fn requests_for_the_owner(id: &str) -> Vec<(Method, String)> {
    vec![
        (Method::POST, "/v1/lock".to_owned()),
        (Method::POST, "/v1/unlock".to_owned()),
        (Method::GET, "/v1/service-keys".to_owned()),
        (Method::POST, "/v1/service-keys".to_owned()),
        (Method::DELETE, format!("/v1/service-keys/{id}")),
        (Method::POST, "/v1/ctap".to_owned()),
        (Method::POST, "/v1/status".to_owned()),
        (Method::DELETE, "/v1/entries".to_owned()),
        (Method::GET, "/v1/generate".to_owned()),
        (Method::GET, "/v1/nothing".to_owned()),
    ]
}

#[tokio::test]
async fn the_owner_adds_lists_and_removes_a_service_key_with_the_client_token() {
    let machine = Machine::init().await;
    let owner = machine.unlocked().await;
    assert_eq!(
        owner.get("/v1/service-keys").await,
        (StatusCode::OK, json!([]))
    );

    let new = json!({"name": "ci", "access": "read"});
    let (status, made) = owner.post("/v1/service-keys", new.clone()).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        (&made["name"], &made["access"]),
        (&new["name"], &json!("read"))
    );
    assert!(made["created"].as_u64().unwrap() > 0);
    let key = made["key"].as_str().unwrap();
    assert!(KeyPair::from_text(key).is_ok(), "the key is a key pair");
    let id = made["id"].as_str().unwrap();

    // The server shows the key once: the list has every other field.
    let mut listed = made.clone();
    listed.as_object_mut().unwrap().remove("key");
    assert_eq!(
        owner.get("/v1/service-keys").await,
        (StatusCode::OK, json!([listed]))
    );

    let (status, body) = owner.post("/v1/service-keys", new).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::CONFLICT, &json!("name_taken"))
    );
    let admin = json!({"name": "other", "access": "admin"});
    let (status, body) = owner.post("/v1/service-keys", admin).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("bad_request"))
    );

    let of_key = format!("/v1/service-keys/{id}");
    assert_eq!(
        owner.delete(&of_key).await,
        (StatusCode::NO_CONTENT, Value::Null)
    );
    for no_key in [
        of_key.as_str(),
        "/v1/service-keys/00",
        "/v1/service-keys/not-hex",
    ] {
        let (status, body) = owner.delete(no_key).await;
        assert_eq!(
            (status, &body["error"]),
            (StatusCode::NOT_FOUND, &json!("not_found"))
        );
    }
    assert_eq!(
        owner.get("/v1/service-keys").await,
        (StatusCode::OK, json!([]))
    );
}

#[tokio::test]
async fn a_vault_with_no_pin_manages_its_service_keys_only_on_an_unlocked_server() {
    let machine = Machine::init().await;
    let owner = machine.unlocked().await;
    let (_, id) = owner.add_service_key("ci", "read").await;
    let (status, _) = owner.post("/v1/lock", json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let new = json!({"name": "deploy", "access": "write"});
    for (status, body) in [
        owner.get("/v1/service-keys").await,
        owner.post("/v1/service-keys", new).await,
        owner.delete(&format!("/v1/service-keys/{id}")).await,
    ] {
        assert_eq!(
            (status, &body["error"]),
            (StatusCode::LOCKED, &json!("locked"))
        );
    }

    // A client token of the access `sign` and no token get the same answer as for every other
    // request.
    let bridge = owner.with(&machine.bridge_token);
    let nobody = owner.with("");
    for client in [&bridge, &nobody] {
        let (status, body) = client.get("/v1/service-keys").await;
        assert_eq!(
            (status, &body["error"]),
            (StatusCode::UNAUTHORIZED, &json!("unauthorized"))
        );
    }
}

#[tokio::test]
async fn a_service_key_reads_while_the_server_is_locked_and_the_server_stays_locked() {
    let machine = Machine::init().await;
    let owner = machine.unlocked().await;
    let of_note = owner.add_entry("todo", note("a note")).await;
    let hotp = json!({"kind": "hotp", "key": RFC_4226_KEY, "digits": 6, "counter": 0, "algorithm": "sha1"});
    let of_hotp = owner.add_entry("otp", hotp).await;
    let seed = json!({"kind": "seed", "seed": format!("{}=", "A".repeat(43))});
    let of_seed = owner.add_entry("seed", seed).await;
    let (key, _) = owner.add_service_key("ci", "read").await;

    // This server never held the server key, and its key protection gives none.
    let owner = machine.locked_for_good().await;
    let agent = owner.with(&key);

    let (status, entries) = agent.get("/v1/entries").await;
    assert_eq!(
        (status, entries.as_array().unwrap().len()),
        (StatusCode::OK, 3)
    );
    let (status, of_site) = agent.get("/v1/entries?site=example.com").await;
    assert_eq!(
        (status, of_site.as_array().unwrap().len()),
        (StatusCode::OK, 3)
    );
    let (status, entry) = agent.get(&of_note).await;
    assert_eq!(
        (status, &entry["secret"]["text"]),
        (StatusCode::OK, &json!("a note"))
    );

    // A code of a `hotp` entry stores the next counter, and a `read` key gets it too.
    let code = format!("{of_hotp}/code");
    assert_eq!(
        agent.post(&code, json!({})).await,
        (StatusCode::OK, json!({"code": "755224"}))
    );
    assert_eq!(
        agent.post(&code, json!({})).await,
        (StatusCode::OK, json!({"code": "287082"}))
    );
    let derivation = json!({"context": "disk", "length": 16});
    let (status, derived) = agent.post(&format!("{of_seed}/derive"), derivation).await;
    assert_eq!(
        (status, derived["key"].as_str().unwrap().len()),
        (StatusCode::OK, 32)
    );
    let (status, made) = agent.post("/v1/generate", json!({"recipe": "uuid"})).await;
    assert_eq!(
        (status, made["value"].as_str().unwrap().len()),
        (StatusCode::OK, 36)
    );

    // The server stays locked for the agent to see, and for every other client.
    assert_eq!(
        agent.get("/v1/status").await,
        (StatusCode::OK, json!({"locked": true}))
    );
    for (status, body) in [
        owner.get("/v1/entries").await,
        owner.get(&of_note).await,
        owner.post(&code, json!({})).await,
    ] {
        assert_eq!(
            (status, &body["error"]),
            (StatusCode::LOCKED, &json!("locked"))
        );
    }
    let bridge = owner.with(&machine.bridge_token);
    let (status, _) = bridge
        .send(Method::POST, "/v1/ctap", Body::from(vec![GET_INFO]))
        .await;
    assert_eq!(status, StatusCode::LOCKED);
}

#[tokio::test]
async fn a_read_key_adds_replaces_and_deletes_no_entry_and_a_write_key_does() {
    let machine = Machine::init().await;
    let owner = machine.unlocked().await;
    let of_note = owner.add_entry("todo", note("a note")).await;
    let (read_key, _) = owner.add_service_key("reader", "read").await;
    let (write_key, _) = owner.add_service_key("writer", "write").await;
    let locked = machine.locked_for_good().await;

    for server in [&owner, &locked] {
        let reader = server.with(&read_key);
        let new = json!({"site": "example.com", "name": "new", "secret": note("new")});
        let replacement = json!({"name": "todo", "secret": note("changed")});
        for (status, body) in [
            reader.post("/v1/entries", new).await,
            reader.put(&of_note, replacement).await,
            reader.delete(&of_note).await,
        ] {
            assert_eq!(
                (status, &body["error"]),
                (StatusCode::UNAUTHORIZED, &json!("unauthorized"))
            );
        }
    }
    let (_, kept) = owner.get(&of_note).await;
    assert_eq!(
        kept["secret"]["text"], "a note",
        "a refused request changes no entry"
    );

    // The write key reads too, and its changes are in the vault of the owner.
    let writer = locked.with(&write_key);
    let of_new = writer.add_entry("new", note("made by an agent")).await;
    let replacement = json!({"name": "todo", "secret": note("changed")});
    let (status, _) = writer.put(&of_note, replacement).await;
    assert_eq!(status, StatusCode::OK);
    let (status, entry) = writer.get(&of_note).await;
    assert_eq!(
        (status, &entry["secret"]["text"]),
        (StatusCode::OK, &json!("changed"))
    );

    let (_, entry) = owner.get(&of_new).await;
    assert_eq!(entry["secret"]["text"], "made by an agent");
    let (_, entry) = owner.get(&of_note).await;
    assert_eq!(entry["secret"]["text"], "changed");

    assert_eq!(
        writer.delete(&of_new).await,
        (StatusCode::NO_CONTENT, Value::Null)
    );
    let (status, _) = owner.get(&of_new).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_service_key_never_gives_lock_unlock_the_service_keys_or_a_ctap_request() {
    let machine = Machine::init().await;
    let owner = machine.unlocked().await;
    let (read_key, id) = owner.add_service_key("reader", "read").await;
    let (write_key, _) = owner.add_service_key("writer", "write").await;
    let locked = machine.locked_for_good().await;

    for server in [&owner, &locked] {
        for key in [&read_key, &write_key] {
            let agent = server.with(key);
            for (method, path) in requests_for_the_owner(&id) {
                let (status, body) = agent.send(method.clone(), &path, Body::empty()).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
                assert_eq!(body["error"], "unauthorized", "{method} {path}");
            }
        }
    }

    // No refused request did its work: the server is not locked, and the keys are there.
    assert_eq!(
        owner.get("/v1/status").await,
        (StatusCode::OK, json!({"locked": false}))
    );
    let (_, keys) = owner.get("/v1/service-keys").await;
    assert_eq!(keys.as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn a_removed_service_key_gets_401_and_the_other_keys_stay_good() {
    let machine = Machine::init().await;
    let owner = machine.unlocked().await;
    let of_note = owner.add_entry("todo", note("a note")).await;
    let (removed_key, id) = owner.add_service_key("old", "write").await;
    let (kept_key, _) = owner.add_service_key("kept", "read").await;
    let locked = machine.locked_for_good().await;
    let (status, _) = locked.with(&removed_key).get(&of_note).await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = owner.delete(&format!("/v1/service-keys/{id}")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    for server in [&owner, &locked] {
        let agent = server.with(&removed_key);
        for (status, body) in [
            agent.get("/v1/status").await,
            agent.get("/v1/entries").await,
            agent.get(&of_note).await,
            agent.delete(&of_note).await,
            agent.post("/v1/generate", json!({"recipe": "uuid"})).await,
        ] {
            assert_eq!(
                (status, &body["error"]),
                (StatusCode::UNAUTHORIZED, &json!("unauthorized"))
            );
        }

        let (status, _) = server.with(&kept_key).get(&of_note).await;
        assert_eq!(status, StatusCode::OK);
    }
}

#[tokio::test]
async fn a_key_pair_that_is_no_service_key_of_the_vault_gets_401() {
    let machine = Machine::init().await;
    let owner = machine.unlocked().await;
    let of_note = owner.add_entry("todo", note("a note")).await;
    owner.add_service_key("ci", "write").await;
    let locked = machine.locked_for_good().await;

    let server_key = String::from_utf8(machine.sealed_server_key.clone()).unwrap();
    let other_key = KeyPair::generate().to_text();
    for server in [&owner, &locked] {
        for key in [&other_key, &server_key, &machine.recovery_key] {
            let (status, body) = server.with(key).get(&of_note).await;
            assert_eq!(
                (status, &body["error"]),
                (StatusCode::UNAUTHORIZED, &json!("unauthorized"))
            );
        }
    }
}

#[tokio::test]
async fn a_service_key_is_good_only_while_the_storage_holds_its_file() {
    let folder = TempDir::new().unwrap();
    let machine = Machine::init_in(&format!("file://{}", folder.path().display())).await;
    let owner = machine.unlocked().await;
    let of_note = owner.add_entry("todo", note("a note")).await;
    let (key, id) = owner.add_service_key("ci", "read").await;
    let agent = machine.locked_for_good().await.with(&key);
    let (status, _) = agent.get(&of_note).await;
    assert_eq!(status, StatusCode::OK);

    // The file is beside the vault in the storage, and no other place holds the service key.
    let file = folder.path().join("service-keys").join(format!("{id}.age"));
    std::fs::remove_file(file).unwrap();

    let (status, _) = agent.get(&of_note).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_use_with_a_service_key_does_not_start_the_idle_time_again() {
    // Only a vault with a PIN has an idle lock.
    let storage = kessl_core::vault::storage_from_url("memory:///", []).unwrap();
    let made = kessl_server::init(storage.clone(), &Plain, Some("1234"))
        .await
        .unwrap();
    let clock = Arc::new(TestClock(AtomicU64::new(1_766_188_800)));
    let server = Server::new(
        storage,
        Arc::new(Plain),
        clock.clone(),
        None,
        made.sealed_server_key,
        Some(Duration::from_secs(60)),
    );
    server.unlock(Some("1234")).await.unwrap();
    let owner = Client {
        router: server.router(Via::Socket),
        bearer: paired(server.clients(), ClientAccess::Full).await,
    };
    let of_note = owner.add_entry("todo", note("a note")).await;
    // This host gives no prompt, so the request for the key gives the PIN.
    let new = json!({"name": "ci", "access": "read", "pin": "1234"});
    let (status, made) = owner.post("/v1/service-keys", new).await;
    assert_eq!(status, StatusCode::CREATED);
    let agent = owner.with(made["key"].as_str().unwrap());

    // A use with the client token starts the idle time again.
    clock.pass(50);
    let (status, _) = owner.get(&of_note).await;
    assert_eq!(status, StatusCode::OK);
    clock.pass(20);
    let (_, state) = owner.get("/v1/status").await;
    assert_eq!(state["locked"], false);

    // A use with a service key does not: 70 seconds after the last use of the owner, the server
    // is locked, and the service key still gets its answer.
    clock.pass(30);
    let (status, _) = agent.get(&of_note).await;
    assert_eq!(status, StatusCode::OK);
    clock.pass(20);
    assert_eq!(
        owner.get("/v1/status").await,
        (StatusCode::OK, json!({"locked": true}))
    );
    let (status, _) = agent.get(&of_note).await;
    assert_eq!(status, StatusCode::OK);
}

/// A prompt that counts how often it shows, and gives the PIN `1234` each time.
struct CountingPrompt(AtomicU32);

impl Prompt for CountingPrompt {
    fn ask<'a>(
        &'a self,
        _reason: Reason<'a>,
        _wrong_pin: bool,
    ) -> Pin<Box<dyn Future<Output = Answer> + Send + 'a>> {
        self.0.fetch_add(1, Ordering::Relaxed);

        Box::pin(async { Answer::Pin("1234".to_owned().into()) })
    }
}

#[tokio::test]
async fn a_request_with_a_service_key_never_shows_the_prompt_of_a_locked_server() {
    let storage = kessl_core::vault::storage_from_url("memory:///", []).unwrap();
    let made = kessl_server::init(storage.clone(), &Plain, Some("1234"))
        .await
        .unwrap();
    let prompt = Arc::new(CountingPrompt(AtomicU32::new(0)));
    let server = Server::new(
        storage,
        Arc::new(Plain),
        Arc::new(TestClock(AtomicU64::new(1_766_188_800))),
        Some(prompt.clone()),
        made.sealed_server_key,
        None,
    );
    server.unlock(Some("1234")).await.unwrap();
    let owner = Client {
        router: server.router(Via::Socket),
        bearer: paired(server.clients(), ClientAccess::Full).await,
    };
    let of_note = owner.add_entry("todo", note("a note")).await;
    let (read_key, _) = owner.add_service_key("reader", "read").await;
    let (write_key, _) = owner.add_service_key("writer", "write").await;
    assert_eq!(
        prompt.0.load(Ordering::Relaxed),
        2,
        "the owner confirmed each key"
    );
    server.lock().await;

    let reader = owner.with(&read_key);
    let writer = owner.with(&write_key);
    let (status, entry) = reader.get(&of_note).await;
    assert_eq!(
        (status, &entry["secret"]["text"]),
        (StatusCode::OK, &json!("a note"))
    );
    let (status, _) = reader.post(&format!("{of_note}/code"), json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "a note has no code");
    writer.add_entry("new", note("made by an agent")).await;
    let (status, _) = writer.delete(&of_note).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    for (method, path) in requests_for_the_owner("00") {
        let (status, _) = reader.send(method.clone(), &path, Body::empty()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }

    assert_eq!(prompt.0.load(Ordering::Relaxed), 2, "no prompt showed");
    assert!(server.is_locked().await);

    // The prompt works: a request for an entry with the client token shows it once.
    let (status, entries) = owner.get("/v1/entries").await;
    assert_eq!(
        (status, entries.as_array().unwrap().len()),
        (StatusCode::OK, 1)
    );
    assert_eq!(prompt.0.load(Ordering::Relaxed), 3);
}

/// Pairs a new client with this access, and gives its client token.
async fn paired(clients: &Clients, access: ClientAccess) -> String {
    let made = clients.pairing_code("test", access).await.unwrap();

    clients.pair(&made.code).await.unwrap().token
}

#[tokio::test]
async fn a_server_with_no_prompt_takes_the_pin_in_the_request_for_a_new_service_key() {
    let storage = kessl_core::vault::storage_from_url("memory:///", []).unwrap();
    let made = kessl_server::init(storage.clone(), &Plain, Some("1234"))
        .await
        .unwrap();
    let server = Server::new(
        storage,
        Arc::new(Plain),
        Arc::new(TestClock(AtomicU64::new(1_766_188_800))),
        None,
        made.sealed_server_key,
        None,
    );
    let owner = Client {
        router: server.router(Via::Socket),
        bearer: paired(server.clients(), ClientAccess::Full).await,
    };

    for unlocked in [false, true] {
        if unlocked {
            server.unlock(Some("1234")).await.unwrap();
        }
        let name = format!("unlocked-{unlocked}");
        let new = |pin: Option<&str>| {
            let mut new = json!({"name": name, "access": "read"});
            if let Some(pin) = pin {
                new["pin"] = json!(pin);
            }
            new
        };

        let (status, body) = owner.post("/v1/service-keys", new(None)).await;
        assert_eq!(
            (status, &body["error"]),
            (StatusCode::BAD_REQUEST, &json!("pin_needed"))
        );
        let (status, body) = owner.post("/v1/service-keys", new(Some("4321"))).await;
        assert_eq!(
            (status, &body["error"]),
            (StatusCode::FORBIDDEN, &json!("wrong_pin"))
        );

        let (status, made) = owner.post("/v1/service-keys", new(Some("1234"))).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(made["name"], name.as_str());
        assert_eq!(
            server.is_locked().await,
            !unlocked,
            "the PIN unlocked nothing"
        );
        let agent = owner.with(made["key"].as_str().unwrap());
        assert_eq!(agent.get("/v1/entries").await, (StatusCode::OK, json!([])));
    }

    let (_, listed) = owner.get("/v1/service-keys").await;
    let names: Vec<&Value> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|key| &key["name"])
        .collect();
    assert_eq!(
        names,
        ["unlocked-false", "unlocked-true"],
        "a refused request made no key"
    );
}
