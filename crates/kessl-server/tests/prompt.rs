//! The prompt of the server, for the PIN of a locked server and for each new service key, driven
//! through the router in process with a prompt of the test.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use kessl_server::{Answer, ClientAccess, Clock, KeyProtection, Prompt, Reason, Server, Via};
use serde_json::{Value, json};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::task::JoinHandle;
use tower::ServiceExt;
use zeroize::Zeroizing;

const PIN: &str = "1234";
const WRONG_PIN: &str = "4321";
#[cfg(feature = "passkey")]
const GET_INFO: u8 = 0x04;

/// The time of the clock when a test sets no other, in seconds since the Unix epoch.
const NOW: u64 = 1_766_188_800;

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

/// The clock of a test: the time that the test set, in seconds since the Unix epoch.
struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::Relaxed))
    }
}

/// The prompt of a test. It gives the answers of the test in their order, and it shows until the
/// test gives the next one.
struct TestPrompt {
    answers: tokio::sync::Mutex<UnboundedReceiver<Answer>>,
    next_answer: UnboundedSender<Answer>,
    /// One value for each time that the prompt showed: whether it said that the PIN before was
    /// wrong.
    shown: Mutex<Vec<bool>>,
    /// The reason of each time that the prompt showed, as `unlock`, or as `new service key`
    /// with the name and the access.
    reasons: Mutex<Vec<String>>,
    showing: AtomicUsize,
}

/// One prompt on the screen, from the time it shows to the time the server drops it.
struct Showing<'a>(&'a AtomicUsize);

impl Drop for Showing<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl TestPrompt {
    fn new() -> Self {
        let (next_answer, answers) = mpsc::unbounded_channel();

        Self {
            answers: tokio::sync::Mutex::new(answers),
            next_answer,
            shown: Mutex::new(Vec::new()),
            reasons: Mutex::new(Vec::new()),
            showing: AtomicUsize::new(0),
        }
    }

    fn gives_the_pin(&self, pin: &str) {
        let pin = Answer::Pin(Zeroizing::new(pin.to_owned()));

        self.next_answer.send(pin).unwrap();
    }

    fn gives_nothing(&self) {
        self.next_answer.send(Answer::Nothing).unwrap();
    }

    fn shown(&self) -> Vec<bool> {
        self.shown.lock().unwrap().clone()
    }

    fn reasons(&self) -> Vec<String> {
        self.reasons.lock().unwrap().clone()
    }

    fn is_showing(&self) -> bool {
        self.showing.load(Ordering::SeqCst) == 1
    }
}

impl Prompt for TestPrompt {
    fn ask<'a>(
        &'a self,
        reason: Reason<'a>,
        wrong_pin: bool,
    ) -> Pin<Box<dyn Future<Output = Answer> + Send + 'a>> {
        Box::pin(async move {
            let before = self.showing.fetch_add(1, Ordering::SeqCst);
            let _showing = Showing(&self.showing);
            assert_eq!(before, 0, "two prompts show at the same time");
            self.shown.lock().unwrap().push(wrong_pin);
            let reason = match reason {
                Reason::Unlock => "unlock".to_owned(),
                Reason::NewServiceKey { name, access } => {
                    format!("new service key {name} {}", json!(access).as_str().unwrap())
                }
            };
            self.reasons.lock().unwrap().push(reason);

            let answer = self.answers.lock().await.recv().await;

            answer.expect("the test holds the sender")
        })
    }
}

#[derive(Clone)]
struct Client {
    router: Router,
    token: String,
}

impl Client {
    async fn send(&self, method: Method, path: &str, body: Body) -> (StatusCode, Vec<u8>) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token))
            .body(body)
            .unwrap();

        let response = self.router.clone().oneshot(request).await.unwrap();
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
        let (status, bytes) = self.send(method, path, body).await;
        let value = match bytes.is_empty() {
            true => Value::Null,
            false => serde_json::from_slice(&bytes).unwrap(),
        };

        (status, value)
    }

    async fn entries(&self) -> (StatusCode, Value) {
        self.json(Method::GET, "/v1/entries", None).await
    }

    async fn is_locked(&self) -> bool {
        let (_, status) = self.json(Method::GET, "/v1/status", None).await;

        status["locked"] == true
    }

    /// Sends the request for the entries on a task of its own, so the test goes on while the
    /// request waits.
    fn asks_for_the_entries(&self) -> JoinHandle<(StatusCode, Value)> {
        let client = self.clone();

        tokio::spawn(async move { client.entries().await })
    }

    /// The same server, asked with another token or with a service key.
    fn with(&self, token: &str) -> Self {
        Self {
            router: self.router.clone(),
            token: token.to_owned(),
        }
    }

    async fn unlock(&self) {
        let pin = json!({"pin": PIN});
        let (status, _) = self.json(Method::POST, "/v1/unlock", Some(pin)).await;

        assert_eq!(status, StatusCode::NO_CONTENT);
    }

    /// Asks for a new service key with this name and access.
    async fn new_service_key(&self, name: &str, access: &str) -> (StatusCode, Value) {
        let new = json!({"name": name, "access": access});

        self.json(Method::POST, "/v1/service-keys", Some(new)).await
    }

    /// Sends the request for a new service key on a task of its own, so the test goes on while
    /// the request waits.
    fn asks_for_a_new_service_key(&self, name: &str) -> JoinHandle<(StatusCode, Value)> {
        let client = self.clone();
        let name = name.to_owned();

        tokio::spawn(async move { client.new_service_key(&name, "read").await })
    }

    async fn service_keys(&self) -> (StatusCode, Value) {
        self.json(Method::GET, "/v1/service-keys", None).await
    }
}

/// Pairs a new client with this access, and gives its client token.
async fn paired(server: &Server, access: ClientAccess) -> String {
    let clients = server.clients();
    let pairing_code = clients.pairing_code("test", access).await.unwrap();

    clients.pair(&pairing_code.code).await.unwrap().token
}

/// One machine with a locked server.
struct Machine {
    prompt: Arc<TestPrompt>,
    clock: Arc<TestClock>,
    client: Client,
    bridge: Client,
}

impl Machine {
    /// A locked server on a new vault, with the prompt and the clock of the test.
    async fn with_a_vault(pin: Option<&str>) -> Self {
        let storage = kessl_core::vault::storage_from_url("memory:///", []).unwrap();
        let made = kessl_server::init(storage.clone(), &Plain, pin)
            .await
            .unwrap();
        let prompt = Arc::new(TestPrompt::new());
        let clock = Arc::new(TestClock(AtomicU64::new(NOW)));

        let server = Server::new(
            storage,
            Arc::new(Plain),
            clock.clone(),
            Some(prompt.clone()),
            made.sealed_server_key,
            None,
        );

        Self {
            prompt,
            clock,
            client: Client {
                router: server.router(Via::Socket),
                token: paired(&server, ClientAccess::Full).await,
            },
            bridge: Client {
                router: server.router(Via::Socket),
                token: paired(&server, ClientAccess::Sign).await,
            },
        }
    }

    async fn locked() -> Self {
        Self::with_a_vault(Some(PIN)).await
    }

    /// Lets the tasks of the test run until the prompt shows.
    async fn until_the_prompt_shows(&self) {
        for _ in 0..10_000 {
            if self.prompt.is_showing() {
                return;
            }
            tokio::task::yield_now().await;
        }

        panic!("no prompt shows");
    }
}

/// Lets every task of the test run as far as it can without an answer of the prompt.
async fn let_the_requests_run() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn a_locked_server_asks_its_user_for_the_pin_and_goes_on_with_the_same_request() {
    let machine = Machine::locked().await;
    assert!(machine.client.is_locked().await);

    machine.prompt.gives_the_pin(PIN);
    let entries = machine.client.entries().await;

    assert_eq!(entries, (StatusCode::OK, json!([])));
    assert!(!machine.client.is_locked().await);
    assert_eq!(machine.prompt.shown(), [false]);

    machine.client.entries().await;
    assert_eq!(
        machine.prompt.shown().len(),
        1,
        "an unlocked server asks nobody"
    );
}

#[cfg(feature = "passkey")]
#[tokio::test]
async fn a_ctap_request_of_a_client_with_the_access_sign_makes_a_locked_server_ask_too() {
    let machine = Machine::locked().await;

    machine.prompt.gives_the_pin(PIN);
    let get_info = Body::from(vec![GET_INFO]);
    let (status, answer) = machine
        .bridge
        .send(Method::POST, "/v1/ctap", get_info)
        .await;

    assert_eq!((status, answer[0]), (StatusCode::OK, 0x00));
    assert_eq!(machine.prompt.shown(), [false]);
}

#[tokio::test]
async fn a_request_for_the_clients_makes_a_locked_server_ask_too() {
    let machine = Machine::locked().await;

    machine.prompt.gives_the_pin(PIN);
    let (status, listed) = machine.client.json(Method::GET, "/v1/clients", None).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed.as_array().unwrap().len(), 2, "{listed}");
    assert_eq!(machine.prompt.shown(), [false]);
    assert!(!machine.client.is_locked().await);
}

#[tokio::test]
async fn a_wrong_pin_shows_the_prompt_again_and_the_third_wrong_pin_ends_as_a_cancel() {
    let machine = Machine::locked().await;

    for _ in 0..3 {
        machine.prompt.gives_the_pin(WRONG_PIN);
    }
    let (status, body) = machine.client.entries().await;

    assert_eq!(status, StatusCode::LOCKED);
    assert_eq!(body["error"], "locked");
    assert_eq!(machine.prompt.shown(), [false, true, true]);

    let (status, _) = machine.client.entries().await;
    assert_eq!(status, StatusCode::LOCKED);
    assert_eq!(machine.prompt.shown().len(), 3, "no prompt for 30 seconds");

    machine.clock.0.store(NOW + 30, Ordering::Relaxed);
    machine.prompt.gives_the_pin(WRONG_PIN);
    machine.prompt.gives_the_pin(PIN);
    let entries = machine.client.entries().await;

    assert_eq!(entries, (StatusCode::OK, json!([])));
    assert_eq!(machine.prompt.shown(), [false, true, true, false, true]);
}

#[tokio::test]
async fn after_a_cancel_the_requests_get_423_and_the_server_asks_again_only_after_30_seconds() {
    let machine = Machine::locked().await;

    machine.prompt.gives_nothing();
    let (status, body) = machine.client.entries().await;
    assert_eq!(status, StatusCode::LOCKED);
    assert_eq!(body["error"], "locked");
    assert_eq!(machine.prompt.shown(), [false]);

    for seconds in [0, 29] {
        machine.clock.0.store(NOW + seconds, Ordering::Relaxed);
        let (status, _) = machine.client.entries().await;
        assert_eq!(status, StatusCode::LOCKED, "after {seconds} seconds");
        assert_eq!(machine.prompt.shown().len(), 1, "after {seconds} seconds");
    }

    machine.clock.0.store(NOW + 30, Ordering::Relaxed);
    machine.prompt.gives_the_pin(PIN);
    let entries = machine.client.entries().await;

    assert_eq!(entries, (StatusCode::OK, json!([])));
    assert_eq!(machine.prompt.shown(), [false, false]);
}

#[tokio::test]
async fn one_prompt_shows_at_a_time_and_the_requests_that_arrive_wait_for_its_answer() {
    let machine = Machine::locked().await;

    let first = machine.client.asks_for_the_entries();
    machine.until_the_prompt_shows().await;
    let second = machine.client.asks_for_the_entries();
    let third = machine.client.asks_for_the_entries();
    let_the_requests_run().await;

    assert!(!first.is_finished() && !second.is_finished() && !third.is_finished());
    assert_eq!(machine.prompt.shown(), [false]);

    machine.prompt.gives_the_pin(PIN);
    for request in [first, second, third] {
        assert_eq!(request.await.unwrap(), (StatusCode::OK, json!([])));
    }
    assert_eq!(
        machine.prompt.shown(),
        [false],
        "one prompt for three requests"
    );
}

#[tokio::test]
async fn the_requests_that_wait_for_a_prompt_that_the_user_cancels_get_423() {
    let machine = Machine::locked().await;

    let first = machine.client.asks_for_the_entries();
    machine.until_the_prompt_shows().await;
    let second = machine.client.asks_for_the_entries();
    let_the_requests_run().await;

    machine.prompt.gives_nothing();
    for request in [first, second] {
        let (status, body) = request.await.unwrap();
        assert_eq!(status, StatusCode::LOCKED);
        assert_eq!(body["error"], "locked");
    }
    assert_eq!(
        machine.prompt.shown(),
        [false],
        "one prompt for two requests"
    );
}

#[tokio::test]
async fn a_request_that_its_client_ended_takes_its_prompt_away() {
    let machine = Machine::locked().await;

    let ended = machine.client.asks_for_the_entries();
    machine.until_the_prompt_shows().await;
    ended.abort();
    let_the_requests_run().await;
    assert!(!machine.prompt.is_showing(), "the prompt still shows");

    machine.prompt.gives_the_pin(PIN);
    let entries = machine.client.entries().await;

    assert_eq!(entries, (StatusCode::OK, json!([])));
    assert_eq!(
        machine.prompt.shown(),
        [false, false],
        "the next request asks at once"
    );
}

#[tokio::test]
async fn an_unlock_while_the_prompt_shows_lets_the_waiting_request_go_on() {
    let machine = Machine::locked().await;

    let waiting = machine.client.asks_for_the_entries();
    machine.until_the_prompt_shows().await;
    let pin = json!({"pin": PIN});
    let (status, _) = machine
        .client
        .json(Method::POST, "/v1/unlock", Some(pin))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    machine.prompt.gives_nothing();

    assert_eq!(waiting.await.unwrap(), (StatusCode::OK, json!([])));
}

#[tokio::test]
async fn a_request_that_needs_no_entry_or_has_no_good_token_causes_no_prompt() {
    let machine = Machine::locked().await;
    let stranger = Client {
        router: machine.client.router.clone(),
        token: "not-a-token".to_owned(),
    };
    let recipe = json!({"recipe": "uuid"});
    let wrong_code = json!({"code": "0011223344556677"});

    let answers = [
        machine.client.json(Method::GET, "/v1/status", None).await,
        machine.client.json(Method::POST, "/v1/lock", None).await,
        machine.client.json(Method::POST, "/v1/unlock", None).await,
        machine
            .client
            .json(Method::POST, "/v1/generate", Some(recipe))
            .await,
        machine.client.json(Method::GET, "/v1/nothing", None).await,
        machine.bridge.json(Method::GET, "/v1/status", None).await,
        machine.bridge.json(Method::GET, "/v1/entries", None).await,
        machine.bridge.json(Method::GET, "/v1/clients", None).await,
        stranger
            .json(Method::POST, "/v1/pair", Some(wrong_code))
            .await,
        stranger.json(Method::GET, "/v1/entries", None).await,
        stranger.json(Method::POST, "/v1/ctap", None).await,
    ];

    let statuses: Vec<u16> = answers.iter().map(|(status, _)| status.as_u16()).collect();
    assert_eq!(
        statuses,
        [200, 204, 400, 200, 404, 200, 401, 401, 403, 401, 401]
    );
    assert!(machine.prompt.shown().is_empty());
    assert!(machine.client.is_locked().await);
}

#[tokio::test]
async fn a_locked_server_of_a_vault_with_no_pin_asks_nobody() {
    let machine = Machine::with_a_vault(None).await;

    let (status, body) = machine.client.entries().await;

    assert_eq!(status, StatusCode::LOCKED);
    assert_eq!(body["error"], "locked");
    assert!(machine.prompt.shown().is_empty());
}

#[tokio::test]
async fn an_unlocked_server_asks_its_user_to_confirm_each_new_service_key() {
    let machine = Machine::locked().await;
    machine.client.unlock().await;
    assert!(machine.prompt.shown().is_empty());

    machine.prompt.gives_the_pin(PIN);
    let (status, made) = machine.client.new_service_key("agent", "read").await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(made["name"], "agent");
    machine.prompt.gives_the_pin(PIN);
    let (status, _) = machine.client.new_service_key("deploy", "write").await;
    assert_eq!(status, StatusCode::CREATED);

    assert_eq!(
        machine.prompt.reasons(),
        ["new service key agent read", "new service key deploy write"]
    );
    assert_eq!(machine.prompt.shown(), [false, false]);
    assert!(!machine.client.is_locked().await);
    let agent = machine.client.with(made["key"].as_str().unwrap());
    assert_eq!(agent.entries().await, (StatusCode::OK, json!([])));

    // The list and the removal of a service key ask nobody on an unlocked server.
    let (status, listed) = machine.client.service_keys().await;
    assert_eq!(
        (status, listed.as_array().unwrap().len()),
        (StatusCode::OK, 2)
    );
    let of_key = format!("/v1/service-keys/{}", made["id"].as_str().unwrap());
    let (status, _) = machine.client.json(Method::DELETE, &of_key, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(machine.prompt.shown().len(), 2);
}

#[tokio::test]
async fn a_locked_server_asks_its_user_to_confirm_a_new_service_key_and_stays_locked() {
    let machine = Machine::locked().await;

    machine.prompt.gives_the_pin(PIN);
    let (status, made) = machine.client.new_service_key("agent", "read").await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(machine.prompt.reasons(), ["new service key agent read"]);
    assert!(machine.client.is_locked().await, "the PIN unlocked nothing");
    let agent = machine.client.with(made["key"].as_str().unwrap());
    assert_eq!(agent.entries().await, (StatusCode::OK, json!([])));
    assert_eq!(machine.prompt.shown().len(), 1);

    // The list of the service keys still needs an unlocked server, so it asks for the unlock.
    machine.prompt.gives_the_pin(PIN);
    let (status, listed) = machine.client.service_keys().await;
    assert_eq!(listed[0]["name"], "agent");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        machine.prompt.reasons(),
        ["new service key agent read", "unlock"]
    );
}

#[tokio::test]
async fn a_wrong_pin_shows_the_confirmation_again_and_the_third_wrong_pin_makes_no_key() {
    let machine = Machine::locked().await;
    machine.client.unlock().await;

    for _ in 0..3 {
        machine.prompt.gives_the_pin(WRONG_PIN);
    }
    let (status, body) = machine.client.new_service_key("agent", "read").await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "not_confirmed");
    assert_eq!(machine.prompt.shown(), [false, true, true]);
    assert_eq!(
        machine.client.service_keys().await,
        (StatusCode::OK, json!([]))
    );

    let (status, body) = machine.client.new_service_key("agent", "read").await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("not_confirmed"))
    );
    assert_eq!(machine.prompt.shown().len(), 3, "no prompt for 30 seconds");

    machine.clock.0.store(NOW + 30, Ordering::Relaxed);
    machine.prompt.gives_the_pin(WRONG_PIN);
    machine.prompt.gives_the_pin(PIN);
    let (status, _) = machine.client.new_service_key("agent", "read").await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(machine.prompt.shown(), [false, true, true, false, true]);
}

#[tokio::test]
async fn a_cancel_makes_no_key_and_the_server_asks_again_only_after_30_seconds() {
    for unlocked in [false, true] {
        let machine = Machine::locked().await;
        if unlocked {
            machine.client.unlock().await;
        }

        machine.prompt.gives_nothing();
        let (status, body) = machine.client.new_service_key("agent", "read").await;
        assert_eq!(
            (status, &body["error"]),
            (StatusCode::FORBIDDEN, &json!("not_confirmed"))
        );
        assert_eq!(machine.client.is_locked().await, !unlocked);

        machine.clock.0.store(NOW + 29, Ordering::Relaxed);
        let (status, _) = machine.client.new_service_key("agent", "read").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(machine.prompt.shown(), [false], "no prompt for 30 seconds");

        machine.clock.0.store(NOW + 30, Ordering::Relaxed);
        machine.prompt.gives_the_pin(PIN);
        let (status, _) = machine.client.new_service_key("agent", "read").await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(machine.prompt.shown(), [false, false]);
        assert_eq!(machine.client.is_locked().await, !unlocked);
    }
}

#[tokio::test]
async fn a_confirmation_waits_for_the_prompt_that_shows_and_shows_after_it() {
    let machine = Machine::locked().await;

    let entries = machine.client.asks_for_the_entries();
    machine.until_the_prompt_shows().await;
    let new_key = machine.client.asks_for_a_new_service_key("agent");
    let_the_requests_run().await;
    assert!(!new_key.is_finished());
    assert_eq!(machine.prompt.reasons(), ["unlock"]);

    machine.prompt.gives_the_pin(PIN);
    assert_eq!(entries.await.unwrap(), (StatusCode::OK, json!([])));
    machine.until_the_prompt_shows().await;
    machine.prompt.gives_the_pin(PIN);

    let (status, _) = new_key.await.unwrap();
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        machine.prompt.reasons(),
        ["unlock", "new service key agent read"],
        "the unlock confirms no service key"
    );
}

#[tokio::test]
async fn a_server_with_a_prompt_takes_no_pin_in_the_request_for_a_new_service_key() {
    let machine = Machine::locked().await;
    machine.client.unlock().await;

    let new = json!({"name": "agent", "access": "read", "pin": PIN});
    let (status, body) = machine
        .client
        .json(Method::POST, "/v1/service-keys", Some(new))
        .await;

    assert_eq!(
        (status, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("bad_request"))
    );
    assert!(machine.prompt.shown().is_empty());
    assert_eq!(
        machine.client.service_keys().await,
        (StatusCode::OK, json!([]))
    );
}

#[tokio::test]
async fn a_vault_with_no_pin_makes_a_service_key_with_no_prompt() {
    let machine = Machine::with_a_vault(None).await;
    let (status, body) = machine.client.new_service_key("agent", "read").await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::LOCKED, &json!("locked"))
    );

    let (status, _) = machine.client.json(Method::POST, "/v1/unlock", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = machine.client.new_service_key("agent", "read").await;

    assert_eq!(status, StatusCode::CREATED);
    assert!(machine.prompt.shown().is_empty());
}
