//! The paired clients of a server, through the router in process: the access of a client token,
//! the routes of the clients, and what a locked server does. The tests of the pairing itself are
//! in `kessl-core`.

mod common;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, StatusCode};
use common::{Client, GET_INFO, NOW, PIN, Plain, TestHost};
use futures_util::TryStreamExt;
use kessl_core::vault::{ClientAccess, Error as VaultError, UnsealedServerKey};
use kessl_server::{Error, FirstClient, Via};
use object_store::{ObjectMeta, ObjectStoreExt};
use serde_json::{Value, json};

/// The seconds that a pairing code works.
const TEN_MINUTES: u64 = 600;

impl TestHost {
    /// Builds the whole server state again on the same storage, as `run` does after a restart,
    /// and unlocks it.
    async fn run(&self) -> Router {
        self.run_via(Via::Socket).await
    }

    /// The same as `run`, with the router of one listener: the socket, or the network.
    async fn run_via(&self, via: Via) -> Router {
        let server = self.server(None, None);
        server.unlock(None).await.unwrap();

        server.router(via)
    }

    /// A new client that `kessl server clients` paired, on this router.
    async fn paired(&self, router: &Router, name: &str, access: ClientAccess) -> Client {
        let now = self.clock.seconds();
        let made = self
            .clients()
            .pairing_code(name, access, now)
            .await
            .unwrap();
        let paired = self.clients().pair(&made.code, now).await.unwrap();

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

impl Client {
    /// A client that sends no client token.
    fn not_paired(router: &Router) -> Self {
        Self {
            router: router.clone(),
            token: None,
        }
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

#[tokio::test]
async fn a_request_with_no_client_token_gets_401_on_every_route_but_the_one_that_pairs() {
    let machine = TestHost::init(None).await;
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
    let machine = TestHost::init(None).await;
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
    let machine = TestHost::init(None).await;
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

    machine.clients().remove(&id_of("tablet")).await.unwrap();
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
    let machine = TestHost::init(None).await;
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
        .clients()
        .pairing_code("phone", ClientAccess::Full, machine.clock.seconds())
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
    let machine = TestHost::init(None).await;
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
async fn the_routes_of_the_clients_answer_a_bad_name_and_a_bad_body_with_400() {
    let machine = TestHost::init(None).await;
    let router = machine.run().await;
    let user = machine.paired(&router, "laptop", ClientAccess::Full).await;

    let new = json!({"name": "a\nb", "access": "full"});
    let (status, body) = user.post("/v1/clients", new).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_name"))
    );
    for access in ["", "admin", "Full"] {
        let new = json!({"name": "phone", "access": access});
        let (status, body) = user.post("/v1/clients", new).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{access:?}");
        assert_eq!(body["error"], "bad_request", "{access:?}");
    }
    let (status, body) = Client::not_paired(&router)
        .post("/v1/pair", json!({}))
        .await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("bad_request"))
    );
    assert_eq!(machine.client_files().await.len(), 1);

    let new = json!({"name": "phone", "access": "sign"});
    let (status, made) = user.post("/v1/clients", new).await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    assert_eq!(made["name"], "phone");
}

#[tokio::test]
async fn a_client_pairs_itself_with_no_code_over_the_socket_and_never_over_the_network() {
    let machine = TestHost::init(None).await;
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

#[tokio::test]
async fn a_new_vault_pairs_its_first_client_and_a_second_one_takes_its_code_back() {
    for pin in [None, Some(PIN)] {
        let with_a_socket = TestHost::init(pin).await;
        assert_eq!(with_a_socket.client_files().await, Vec::<String>::new());

        let (machine, first) = TestHost::init_with_first_client(pin, "kessl").await;
        let unsealed = UnsealedServerKey::unseal(&Plain, &machine.sealed_server_key).unwrap();
        assert_eq!(unsealed.has_pin(), pin.is_some());
        assert_eq!(first.client.name, "kessl");
        assert_eq!(first.client.access, ClientAccess::Full);
        assert_eq!(first.client.expires, Some(NOW + TEN_MINUTES));

        let server = machine.server(None, None);
        server.unlock(pin).await.unwrap();
        let mut user = Client::not_paired(&server.router(Via::Network));
        let paired = user.pair(&json!(first.code)).await;
        assert_eq!(paired["id"], json!(first.client.id));
        assert_eq!(paired["access"], "full");

        let first_client = FirstClient {
            name: "kessl",
            now: machine.clock.seconds(),
        };
        let again = kessl_server::init(machine.storage.clone(), &Plain, pin, Some(first_client));
        assert!(
            matches!(again.await, Err(Error::Vault(VaultError::VaultExists))),
            "a storage holds one vault"
        );
        let (status, listed) = user.get("/v1/clients").await;
        assert_eq!(
            status,
            StatusCode::OK,
            "the first client has the access `full`"
        );
        assert_eq!(listed.as_array().map(Vec::len), Some(1), "{listed}");
        assert_eq!(listed[0]["id"], json!(first.client.id), "{listed}");
        assert_eq!(machine.client_files().await.len(), 1);
        assert_eq!(
            machine.server(None, None).unlock(pin).await.ok(),
            Some(()),
            "the first vault stays"
        );
    }
}
