//! The server of kessl on Cloudflare Workers: the startup of this host. It builds only for
//! `wasm32-unknown-unknown`, and `src/main.rs` is the startup on a Linux machine.
//!
//! The fetch handler passes every request to one Durable Object, which holds the server of the
//! vault in memory. The vault and its paired clients are in an R2 bucket. The server key and the
//! token of the route that makes the vault are secrets of the Worker. The page `docs/workers.md`
//! says how someone deploys it.

mod storage;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use kessl_core::vault::{KeyPair, Storage, Vault};
use serde_json::json;
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use tower_service::Service;
use worker::{
    Context, Date, DurableObject, Env, HttpRequest, Method, Request, Response, State,
    console_error, durable_object, event, wasm_bindgen,
};

use self::storage::R2Storage;
use crate::{ClientAccess, Clients, Clock, KeyProtection, Server, Via};

/// The binding of the Durable Object class `VaultServer`.
const SERVER_BINDING: &str = "SERVER";
/// The name of the one Durable Object of a Worker. One Worker serves one vault.
const SERVER_NAME: &str = "vault";
/// The binding of the R2 bucket that holds the vault.
const VAULT_BINDING: &str = "VAULT";

const SERVER_KEY_SECRET: &str = "KESSL_SERVER_KEY";
/// The secret that a request to the route that makes the vault sends. No other route takes it.
const INIT_TOKEN_SECRET: &str = "KESSL_INIT_TOKEN";

/// The route that makes the first vault of a Worker.
const INIT_PATH: &str = "/v1/init";

/// The name of the first client of a new vault.
const FIRST_CLIENT: &str = "kessl";

/// The name of a secret or of a binding that the Worker does not have.
struct Missing(&'static str);

/// The key protection of a Worker: the secret `KESSL_SERVER_KEY`.
///
/// Cloudflare keeps a secret encrypted and gives it to this Worker alone. So the secret holds
/// the text of the server key as it is, and the server opens its key with no PIN. A Worker with
/// no such secret has a server that stays locked.
struct WorkerSecret;

impl KeyProtection for WorkerSecret {
    fn seal(&self, server_key: &[u8]) -> io::Result<Vec<u8>> {
        Ok(server_key.to_vec())
    }

    fn unseal(&self, sealed: &[u8]) -> io::Result<Vec<u8>> {
        if sealed.is_empty() {
            let reason = format!("the Worker has no secret `{SERVER_KEY_SECRET}`");
            return Err(io::Error::other(reason));
        }

        Ok(sealed.to_vec())
    }
}

/// The clock of a Worker: the clock of JavaScript.
struct WorkerClock;

impl Clock for WorkerClock {
    fn now(&self) -> Duration {
        Duration::from_millis(Date::now().as_millis())
    }
}

/// Passes every request to the one Durable Object of the Worker.
#[event(fetch)]
async fn fetch(request: Request, env: Env, _: Context) -> worker::Result<Response> {
    let server = env
        .durable_object(SERVER_BINDING)?
        .id_from_name(SERVER_NAME)?
        .get_stub()?;

    server.fetch_with_request(request).await
}

// @lat: [[architecture#The server on Cloudflare Workers]]
/// The Durable Object that holds the server of one vault.
///
/// Cloudflare runs one instance of it, so every request reaches the same server: the mutex of
/// the server runs one request at a time, and the security key keeps its state between two
/// requests. Cloudflare removes an idle instance from memory. The next request then makes the
/// server again, and the server opens its key again by itself.
#[durable_object]
pub struct VaultServer {
    env: Env,
    /// The router of the server that unlocked. The mutex lets one request at a time start the
    /// server.
    router: Mutex<Option<Router>>,
}

impl DurableObject for VaultServer {
    fn new(_: State, env: Env) -> Self {
        Self {
            env,
            router: Mutex::new(None),
        }
    }

    async fn fetch(&self, request: Request) -> worker::Result<Response> {
        if request.path() == INIT_PATH {
            return self.init(&request).await;
        }

        let mut router = match self.router().await {
            Ok(router) => router,
            Err(missing) => return not_set_up(missing),
        };
        let Ok(response) = router.call(HttpRequest::try_from(request)?).await;

        Response::try_from(response)
    }
}

impl VaultServer {
    /// The router of the server. The first request starts the server.
    ///
    /// A server that did not unlock answers its one request and is not kept, so the next request
    /// starts the server again. A storage that failed once then leaves no locked server behind.
    async fn router(&self) -> Result<Router, Missing> {
        let mut kept = self.router.lock().await;
        if let Some(router) = &*kept {
            return Ok(router.clone());
        }

        let server = self.server()?;
        match server.unlock(None).await {
            Ok(()) => *kept = Some(server.router(Via::Network)),
            Err(error) => console_error!("kessl: the server starts locked: {error}"),
        }

        Ok(server.router(Via::Network))
    }

    /// A locked server from the bindings of the Worker.
    fn server(&self) -> Result<Server, Missing> {
        let server_key = self.secret(SERVER_KEY_SECRET).unwrap_or_default();

        Ok(Server::new(
            self.storage()?,
            Arc::new(WorkerSecret),
            Arc::new(WorkerClock),
            // A Worker has no person to ask for a PIN, and its server key has none.
            None,
            server_key.into_bytes(),
            // A server with no PIN unlocks again by itself, so an idle lock gives nothing here.
            None,
        ))
    }

    /// Makes the first vault of the Worker, and gives the server key, the recovery key, and the
    /// pairing URL of the first client once.
    ///
    /// The owner puts the server key in the secret `KESSL_SERVER_KEY`, because a Worker cannot
    /// set its own secrets. The route needs the token in the secret `KESSL_INIT_TOKEN`, because
    /// the vault has no client yet. It makes a vault only while the bucket holds none.
    async fn init(&self, request: &Request) -> worker::Result<Response> {
        let init_token = match self.secret(INIT_TOKEN_SECRET) {
            Ok(init_token) => init_token,
            Err(missing) => return not_set_up(missing),
        };
        if !sent_token(request, &init_token) {
            return error(
                401,
                "unauthorized",
                "the request has no right token of this route",
            );
        }
        if request.method() != Method::Post {
            let message = "the route does not take this method";
            return error(405, "method_not_allowed", message);
        }
        let storage = match self.storage() {
            Ok(storage) => storage,
            Err(missing) => return not_set_up(missing),
        };

        // A new vault has no client, so it gives the pairing code of the first one. The code comes
        // first, so a storage that fails here leaves no vault whose keys nobody got.
        let clients = Clients::new(storage.clone(), Arc::new(WorkerClock));
        let first = match clients.pairing_code(FIRST_CLIENT, ClientAccess::Full).await {
            Ok(first) => first,
            Err(failure) => return error(500, "internal", &failure.to_string()),
        };

        let server_key = KeyPair::generate();
        let recovery_key = KeyPair::generate();
        let made: Result<Vault, _> = Vault::create(storage, &server_key, &recovery_key).await;
        // The token of this route gives no client of a vault that it did not make.
        if made.is_err() {
            let _ = clients.remove(&first.client.id).await;
        }
        match made {
            Ok(_) => {}
            Err(kessl_core::vault::Error::VaultExists) => {
                return error(409, "vault_exists", "the bucket already holds a vault");
            }
            Err(failure) => return error(500, "internal", &failure.to_string()),
        }

        let origin = request.url()?.origin().ascii_serialization();

        let keys = json!({
            "server_key": server_key.to_text(),
            "recovery_key": recovery_key.to_text(),
            "pairing_url": format!("{origin}/#{}", first.code),
        });

        Ok(Response::from_json(&keys)?.with_status(201))
    }

    fn storage(&self) -> Result<Storage, Missing> {
        let bucket = self
            .env
            .bucket(VAULT_BINDING)
            .map_err(|_| Missing(VAULT_BINDING))?;

        Ok(Arc::new(R2Storage::new(bucket)))
    }

    /// The text of a secret of the Worker. A secret that is not set or is empty is missing, so an
    /// empty token opens nothing.
    fn secret(&self, name: &'static str) -> Result<String, Missing> {
        let secret = self.env.secret(name).map_err(|_| Missing(name))?;
        let secret = secret.to_string();
        let text = secret.trim();
        if text.is_empty() {
            return Err(Missing(name));
        }

        Ok(text.to_owned())
    }
}

/// Whether a request has the header `Authorization: Bearer <token>` with this token.
fn sent_token(request: &Request, token: &str) -> bool {
    let header = request.headers().get("Authorization").ok().flatten();
    let sent = header
        .as_deref()
        .and_then(|value| value.strip_prefix("Bearer "));

    sent.is_some_and(|sent| sent.as_bytes().ct_eq(token.as_bytes()).into())
}

/// The answer of a Worker that cannot make its server.
fn not_set_up(Missing(name): Missing) -> worker::Result<Response> {
    let message = format!("the Worker has no secret or binding `{name}`");

    error(503, "not_set_up", &message)
}

/// An error in the form of the HTTP API: `{"error": "<code>", "message": "<text>"}`.
fn error(status: u16, code: &str, message: &str) -> worker::Result<Response> {
    let body = json!({"error": code, "message": message});

    Ok(Response::from_json(&body)?.with_status(status))
}
