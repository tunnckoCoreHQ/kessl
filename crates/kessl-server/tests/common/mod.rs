//! The test host of the server tests: a new vault on a storage, a key protection that seals
//! nothing, a clock that the test sets, and a client that drives the router in process.

// Each test file uses a part of this module.
#![allow(dead_code)]

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use kessl_core::vault::{ClientAccess, Clients, PairingCode, Storage};
use kessl_server::{Clock, FirstClient, KeyProtection, Prompt, Server};
use serde_json::Value;
use tower::ServiceExt;

/// The time of the clock when a test sets no other, in seconds since the Unix epoch.
pub const NOW: u64 = 1_766_188_800;

pub const PIN: &str = "1234";

/// The CTAP request `getInfo`.
pub const GET_INFO: u8 = 0x04;

/// Whether the text has this length and only the hex digits in lowercase.
pub fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|byte| b"0123456789abcdef".contains(&byte))
}

/// A protection that seals nothing, for a machine with no TPM.
pub struct Plain;

impl KeyProtection for Plain {
    fn seal(&self, server_key: &[u8]) -> io::Result<Vec<u8>> {
        Ok(server_key.to_vec())
    }

    fn unseal(&self, sealed: &[u8]) -> io::Result<Vec<u8>> {
        Ok(sealed.to_vec())
    }
}

/// The clock of a test, in milliseconds: the time that the test set, from `NOW` on.
pub struct TestClock(AtomicU64);

/// The clock starts at `NOW`.
impl Default for TestClock {
    fn default() -> Self {
        Self(AtomicU64::new(NOW * 1000))
    }
}

impl TestClock {
    pub fn set(&self, seconds: u64) {
        self.0.store(seconds * 1000, Ordering::Relaxed);
    }

    pub fn pass(&self, seconds: u64) {
        self.pass_millis(seconds * 1000);
    }

    pub fn pass_millis(&self, milliseconds: u64) {
        self.0.fetch_add(milliseconds, Ordering::Relaxed);
    }

    /// The whole seconds since the Unix epoch.
    pub fn seconds(&self) -> u64 {
        self.now().as_secs()
    }
}

impl Clock for TestClock {
    fn now(&self) -> Duration {
        Duration::from_millis(self.0.load(Ordering::Relaxed))
    }
}

/// One machine: a storage with a new vault, the clock of the test, and what `init` leaves for
/// the server. Its servers seal with `Plain`.
#[derive(Clone)]
pub struct TestHost {
    pub storage: Storage,
    pub clock: Arc<TestClock>,
    pub sealed_server_key: Vec<u8>,
    pub recovery_key: String,
}

impl TestHost {
    /// A new vault with this PIN, in the memory of the process.
    pub async fn init(pin: Option<&str>) -> Self {
        Self::init_in("memory:///", pin).await
    }

    /// A new vault with this PIN, in the storage at this URL.
    pub async fn init_in(storage_url: &str, pin: Option<&str>) -> Self {
        Self::make(storage_url, pin, None).await.0
    }

    /// A new vault with this PIN, in the memory of the process, and the pairing code of a first
    /// client with this name, as a host with no socket makes it.
    pub async fn init_with_first_client(pin: Option<&str>, name: &str) -> (Self, PairingCode) {
        let (host, pairing_code) = Self::make("memory:///", pin, Some(name)).await;

        (host, pairing_code.unwrap())
    }

    async fn make(
        storage_url: &str,
        pin: Option<&str>,
        first_client: Option<&str>,
    ) -> (Self, Option<PairingCode>) {
        let storage = kessl_core::vault::storage_from_url(storage_url, []).unwrap();
        let clock = Arc::new(TestClock::default());
        let first_client = first_client.map(|name| FirstClient {
            name,
            now: clock.seconds(),
        });
        let made = kessl_server::init(storage.clone(), &Plain, pin, first_client)
            .await
            .unwrap();

        let host = Self {
            storage,
            clock,
            sealed_server_key: made.sealed_server_key,
            recovery_key: made.recovery_key,
        };

        (host, made.first_pairing_code)
    }

    /// The clients as `kessl server clients` reaches them: on the storage, with no server.
    pub fn clients(&self) -> Clients {
        Clients::new(self.storage.clone())
    }

    /// Pairs a new client with this access, and gives its client token.
    pub async fn pair(&self, access: ClientAccess) -> String {
        let clients = self.clients();
        let now = self.clock.seconds();
        let pairing_code = clients.pairing_code("test", access, now).await.unwrap();

        clients.pair(&pairing_code.code, now).await.unwrap().token
    }

    /// A locked server of the vault, with this prompt and this idle time. Each call builds the
    /// whole server state again on the same storage, as `run` does after a restart.
    pub fn server(&self, prompt: Option<Arc<dyn Prompt>>, idle_time: Option<Duration>) -> Server {
        Server::new(
            self.storage.clone(),
            Arc::new(Plain),
            self.clock.clone(),
            prompt,
            self.sealed_server_key.clone(),
            idle_time,
        )
    }
}

/// One client of a server, through its router in process: what it sends as its token, a client
/// token or a service key.
#[derive(Clone)]
pub struct Client {
    pub router: Router,
    pub token: Option<String>,
}

impl Client {
    /// The same server, asked with another token or with a service key.
    pub fn with(&self, token: &str) -> Self {
        Self {
            router: self.router.clone(),
            token: Some(token.to_owned()),
        }
    }

    pub async fn send(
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

    /// Sends a request with a JSON body or none, and gives the JSON of the answer, or `null` for
    /// an answer with no body.
    pub async fn json(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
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

    pub async fn get(&self, path: &str) -> (StatusCode, Value) {
        self.json(Method::GET, path, None).await
    }

    pub async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.json(Method::POST, path, Some(body)).await
    }

    pub async fn put(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.json(Method::PUT, path, Some(body)).await
    }

    pub async fn delete(&self, path: &str) -> (StatusCode, Value) {
        self.json(Method::DELETE, path, None).await
    }
}
