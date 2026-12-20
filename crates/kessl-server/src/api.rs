//! The HTTP API of the server.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, Request, State};
use axum::handler::Handler;
use axum::http::{Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, delete, get, post, put};
use axum::{Json, Router};
use kessl_core::vault::{Access, Entry, Recipe, Secret};
#[cfg(feature = "passkey")]
use kessl_fido::passkey::Passkey;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::error::Category;
use serde_json::{Value, json};

use crate::clients::ClientAccess;
use crate::server::{Bearer, Error, Locked, Refusal, Server, Via};
#[cfg(feature = "passkey")]
use crate::{server::Unlocked, session};

// @lat: [[server#The route table]]
/// Every route of the API, with what a paired client and a service key need to use it. A route
/// that names no access is for a client with the access `full`, and for no service key.
fn routes() -> Vec<Route> {
    use Access::{Read, Write};
    use ClientAccess::{Full, Sign};

    vec![
        Route::get("/v1/status", status).access(Sign, Some(Read)),
        Route::post("/v1/lock", lock),
        Route::post("/v1/unlock", unlock),
        Route::post("/v1/pair", pair).no_token(),
        Route::get("/v1/clients", list_clients),
        Route::post("/v1/clients", add_client),
        Route::delete("/v1/clients/{id}", remove_client),
        Route::get("/v1/entries", list_entries).access(Full, Some(Read)),
        Route::post("/v1/entries", add_entry).access(Full, Some(Write)),
        Route::get("/v1/entries/{site}/{id}", get_entry).access(Full, Some(Read)),
        Route::put("/v1/entries/{site}/{id}", replace_entry).access(Full, Some(Write)),
        Route::delete("/v1/entries/{site}/{id}", delete_entry).access(Full, Some(Write)),
        Route::post("/v1/entries/{site}/{id}/code", next_code).access(Full, Some(Read)),
        Route::post("/v1/entries/{site}/{id}/derive", derive_key).access(Full, Some(Read)),
        Route::post("/v1/generate", generate).access(Full, Some(Read)),
        Route::get("/v1/service-keys", list_service_keys),
        Route::post("/v1/service-keys", add_service_key),
        Route::delete("/v1/service-keys/{id}", remove_service_key),
        Route::post("/v1/ctap", ctap).access(Sign, None),
    ]
}

/// One row of the route table: a method, a path, its handler, and what its requests need.
struct Route {
    method: Method,
    path: &'static str,
    handler: MethodRouter<Server>,
    needs: Needs,
}

impl Route {
    fn get<H: Handler<T, Server>, T: 'static>(path: &'static str, handler: H) -> Self {
        Self::new(Method::GET, path, get(handler))
    }

    fn post<H: Handler<T, Server>, T: 'static>(path: &'static str, handler: H) -> Self {
        Self::new(Method::POST, path, post(handler))
    }

    fn put<H: Handler<T, Server>, T: 'static>(path: &'static str, handler: H) -> Self {
        Self::new(Method::PUT, path, put(handler))
    }

    fn delete<H: Handler<T, Server>, T: 'static>(path: &'static str, handler: H) -> Self {
        Self::new(Method::DELETE, path, delete(handler))
    }

    /// A route for a client with the access `full` and for no service key, until its row names
    /// another access.
    fn new(method: Method, path: &'static str, handler: MethodRouter<Server>) -> Self {
        Self {
            method,
            path,
            handler,
            needs: Needs::FULL,
        }
    }

    /// Names the access that a paired client needs for the route, and the access that a service
    /// key needs, or `None` when no service key is good for it.
    fn access(self, client: ClientAccess, service_key: Option<Access>) -> Self {
        let needs = Needs::Token {
            client,
            service_key,
        };

        Self { needs, ..self }
    }

    /// Lets every request of the route through with no token, because a new client has none.
    fn no_token(self) -> Self {
        Self {
            needs: Needs::NoToken,
            ..self
        }
    }
}

/// What a request of a route needs from its bearer.
#[derive(Clone, Copy)]
enum Needs {
    /// No token: the check reads none.
    NoToken,
    /// The client token of a paired client with the access `client`, or a service key with the
    /// access `service_key`.
    Token {
        client: ClientAccess,
        service_key: Option<Access>,
    },
}

impl Needs {
    /// What a route needs when its row names no access, and what a request that no route takes
    /// needs. So only a client with the access `full` learns that a route or a method is not
    /// there.
    const FULL: Needs = Needs::Token {
        client: ClientAccess::Full,
        service_key: None,
    };

    /// True when `bearer` is good for a request with these needs. A client with the access
    /// `full` is good for every request.
    fn allow(self, bearer: &Bearer) -> bool {
        let Needs::Token {
            client,
            service_key,
        } = self
        else {
            return true;
        };

        match bearer {
            Bearer::Client(ClientAccess::Full) => true,
            Bearer::Client(ClientAccess::Sign) => client == ClientAccess::Sign,
            Bearer::ServiceKey { access, .. } => {
                service_key.is_some_and(|needed| access.includes(needed))
            }
        }
    }
}

/// The state of the check of the token: the server, and the method, the path, and the needs of
/// each row of the route table.
#[derive(Clone)]
struct TokenCheck {
    server: Server,
    routes: Arc<[(Method, &'static str, Needs)]>,
}

impl TokenCheck {
    /// What a request needs: what the row of its route names, or `Needs::FULL` when no route
    /// takes it.
    fn needs(&self, method: &Method, path: &str) -> Needs {
        self.routes
            .iter()
            .find(|(route_method, route_path, _)| route_method == method && fits(route_path, path))
            .map_or(Needs::FULL, |(_, _, needs)| *needs)
    }
}

/// True when the path of a request fits the path of a route. A segment `{name}` of the route
/// fits any one segment of the request.
fn fits(route_path: &str, path: &str) -> bool {
    let (route_segments, segments) = (route_path.split('/'), path.split('/'));

    route_segments.clone().count() == segments.clone().count()
        && route_segments
            .zip(segments)
            .all(|(route_segment, segment)| {
                route_segment == segment || route_segment.starts_with('{')
            })
}

/// An error of the API: a status, and the JSON `{"error": "<code>", "message": "<text>"}`.
pub(crate) struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({"error": self.code, "message": self.message});

        (self.status, Json(body)).into_response()
    }
}

impl From<Error> for ApiError {
    fn from(error: Error) -> Self {
        let (status, code) = match error {
            Error::ClientName => (StatusCode::BAD_REQUEST, "invalid_name"),
            Error::WrongCode => (StatusCode::FORBIDDEN, "wrong_code"),
            Error::NoClient => (StatusCode::NOT_FOUND, "not_found"),
            Error::PinNeeded => (StatusCode::BAD_REQUEST, "pin_needed"),
            Error::WrongPin => (StatusCode::FORBIDDEN, "wrong_pin"),
            Error::NotConfirmed => (StatusCode::FORBIDDEN, "not_confirmed"),
            Error::PinInRequest => (StatusCode::BAD_REQUEST, "bad_request"),
            _ => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        };

        Self::new(status, code, error.to_string())
    }
}

impl From<Locked> for ApiError {
    fn from(_: Locked) -> Self {
        Self::new(StatusCode::LOCKED, "locked", "the server is locked")
    }
}

impl From<Refusal> for ApiError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Locked => Locked.into(),
            Refusal::Error(error) => error.into(),
        }
    }
}

impl From<kessl_core::vault::Error> for ApiError {
    fn from(error: kessl_core::vault::Error) -> Self {
        use kessl_core::vault::Error;

        let (status, code) = match error {
            Error::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            Error::Exists => (StatusCode::CONFLICT, "exists"),
            Error::Changed => (StatusCode::CONFLICT, "changed"),
            Error::InvalidId => (StatusCode::BAD_REQUEST, "invalid_id"),
            Error::WrongKind => (StatusCode::BAD_REQUEST, "wrong_kind"),
            Error::InvalidSecret(_) => (StatusCode::BAD_REQUEST, "invalid_secret"),
            Error::InvalidLength => (StatusCode::BAD_REQUEST, "invalid_length"),
            Error::InvalidRecipe(_) => (StatusCode::BAD_REQUEST, "invalid_recipe"),
            Error::NoServiceKey => (StatusCode::NOT_FOUND, "not_found"),
            Error::NameTaken => (StatusCode::CONFLICT, "name_taken"),
            _ => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        };

        Self::new(status, code, error.to_string())
    }
}

#[derive(Deserialize)]
struct Filter {
    site: Option<String>,
}

#[derive(Deserialize)]
struct NewEntry {
    site: String,
    name: String,
    secret: Secret,
}

#[derive(Deserialize)]
struct Replacement {
    name: String,
    secret: Secret,
}

#[derive(Deserialize)]
struct Unlock {
    pin: Option<String>,
}

#[derive(Deserialize)]
struct Derivation {
    context: String,
    length: usize,
}

#[derive(Deserialize)]
struct NewClient {
    name: String,
    access: ClientAccess,
}

/// A request of pairing: a pairing code, or, over the socket of the vault only, the name and the
/// access of a client that pairs itself.
#[derive(Deserialize)]
#[serde(untagged)]
enum Pairing {
    Code { code: String },
    Here { name: String, access: ClientAccess },
}

/// A request for a new service key. A server whose host gives no prompt takes the PIN here.
#[derive(Deserialize)]
struct NewServiceKey {
    name: String,
    access: Access,
    pin: Option<String>,
}

/// The router of the route table. Two rows with one path and two methods share one route of
/// `axum`.
pub(crate) fn router(server: Server, via: Via) -> Router {
    let mut router = Router::new();
    let mut needs = Vec::new();
    for route in routes() {
        needs.push((route.method, route.path, route.needs));
        router = router.route(route.path, route.handler);
    }
    let check = TokenCheck {
        server: server.clone(),
        routes: needs.into(),
    };
    let token = middleware::from_fn_with_state(check, require_token);
    let idle_lock = middleware::from_fn_with_state(server.clone(), lock_if_idle);

    router
        .fallback(no_such_route)
        .method_not_allowed_fallback(no_such_method)
        .layer(token)
        .layer(idle_lock)
        // The last layer runs first, so every other layer and every handler can read the way.
        .layer(Extension(via))
        .with_state(server)
}

/// Locks a server whose idle time is over, before any route answers and before the check of the
/// token. Nothing runs between two requests on every host, so each request looks first.
async fn lock_if_idle(State(server): State<Server>, request: Request, next: Next) -> Response {
    server.lock_if_idle().await;

    next.run(request).await
}

// @lat: [[server#The bearer of a request]]
/// Lets a request through when it sent a client token or a service key that is good for its
/// route, as the route table names it. The route of the pairing reads no token, because a new
/// client has none yet.
///
/// The handler gets what the request sent as a `Bearer`.
async fn require_token(
    State(check): State<TokenCheck>,
    mut request: Request,
    next: Next,
) -> Response {
    let needs = check.needs(request.method(), request.uri().path());
    if let Needs::NoToken = needs {
        return next.run(request).await;
    }

    let sent = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::to_owned);
    let bearer = match sent {
        Some(sent) => check.server.bearer(&sent).await,
        None => Ok(None),
    };
    let bearer = match bearer {
        Ok(bearer) => bearer,
        // Nothing has shown yet who asks, so the answer quotes no error of the storage.
        Err(_) => {
            return ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "the server cannot check the client token or the service key",
            )
            .into_response();
        }
    };

    let Some(bearer) = bearer.filter(|bearer| needs.allow(bearer)) else {
        return ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "the request has no token that is good for it",
        )
        .into_response();
    };

    request.extensions_mut().insert(bearer);
    next.run(request).await
}

async fn no_such_route() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "not_found", "no such route")
}

async fn no_such_method() -> ApiError {
    ApiError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "the route does not take this method",
    )
}

/// Says if the server is locked, and when a server with an idle lock locks itself. A request for
/// the status is no use of an entry.
async fn status(State(server): State<Server>) -> Json<Value> {
    let Ok(unlocked) = server.unlocked().await else {
        return Json(json!({"locked": true}));
    };

    let mut status = json!({"locked": false});
    if let Some(locks_at) = server.locks_at(&unlocked) {
        status["locks_at"] = json!(locks_at.as_secs());
    }

    Json(status)
}

async fn lock(State(server): State<Server>) -> StatusCode {
    server.lock().await;

    StatusCode::NO_CONTENT
}

async fn unlock(State(server): State<Server>, body: Bytes) -> Result<StatusCode, ApiError> {
    let pin = match body.is_empty() {
        true => None,
        false => read_json::<Unlock>(&body)?.pin,
    };

    server.unlock(pin.as_deref()).await.map_err(|error| {
        let (status, code) = match error {
            Error::PinNeeded => (StatusCode::BAD_REQUEST, "pin_needed"),
            Error::WrongPin => (StatusCode::FORBIDDEN, "wrong_pin"),
            _ => (StatusCode::INTERNAL_SERVER_ERROR, "unlock_failed"),
        };

        ApiError::new(status, code, error.to_string())
    })?;

    Ok(StatusCode::NO_CONTENT)
}

async fn list_entries(
    State(server): State<Server>,
    Extension(bearer): Extension<Bearer>,
    Query(filter): Query<Filter>,
) -> Result<Json<Value>, ApiError> {
    let vault = server.vault_for(&bearer).await?;

    let entries = match filter.site {
        Some(site) => vault.list(&site).await?,
        None => vault.list_all().await?,
    };
    server.used_by(&bearer);
    let listed = entries.iter().map(without_secret).collect();

    Ok(Json(Value::Array(listed)))
}

async fn add_entry(
    State(server): State<Server>,
    Extension(bearer): Extension<Bearer>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let vault = server.vault_for(&bearer).await?;
    let new: NewEntry = read_json(&body)?;

    let mut entry = Entry::new(&new.site, &new.name, new.secret, server.now());
    if let Some(id) = passkey_id(&entry.site, &entry.secret)? {
        entry.id = id;
    }
    vault.put(&entry).await?;
    server.used_by(&bearer);

    Ok((StatusCode::CREATED, Json(without_secret(&entry))))
}

async fn get_entry(
    State(server): State<Server>,
    Extension(bearer): Extension<Bearer>,
    Path((site, id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let vault = server.vault_for(&bearer).await?;

    let entry = vault.get(&site, &id).await?;
    server.used_by(&bearer);
    let mut shown = json!(entry);
    if matches!(entry.secret, Secret::Passkey { .. }) {
        shown["secret"] = json!({"kind": "passkey"});
    }

    Ok(Json(shown))
}

async fn replace_entry(
    State(server): State<Server>,
    Extension(bearer): Extension<Bearer>,
    Path((site, id)): Path<(String, String)>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let vault = server.vault_for(&bearer).await?;
    let replacement: Replacement = read_json(&body)?;
    let id_of_passkey = passkey_id(&site, &replacement.secret)?;
    if id_of_passkey.is_some_and(|id_of_passkey| id_of_passkey != id) {
        return Err(invalid_passkey());
    }

    // Another server can change the entry between the read and the write. Then the vault
    // refuses the write, and the replacement goes on the entry as it is now.
    let entry = loop {
        let mut entry = vault.get(&site, &id).await?;
        entry.name = replacement.name.clone();
        entry.secret = replacement.secret.clone();
        entry.updated = server.now();

        match vault.put(&entry).await {
            Err(kessl_core::vault::Error::Changed) => continue,
            stored => stored?,
        }

        break entry;
    };
    server.used_by(&bearer);

    Ok(Json(without_secret(&entry)))
}

async fn delete_entry(
    State(server): State<Server>,
    Extension(bearer): Extension<Bearer>,
    Path((site, id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let vault = server.vault_for(&bearer).await?;

    vault.delete(&site, &id, server.now()).await?;
    server.used_by(&bearer);

    Ok(StatusCode::NO_CONTENT)
}

async fn next_code(
    State(server): State<Server>,
    Extension(bearer): Extension<Bearer>,
    Path((site, id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let vault = server.vault_for(&bearer).await?;

    let code = vault.code(&site, &id, server.now()).await?;
    server.used_by(&bearer);

    Ok(Json(json!({"code": code})))
}

async fn derive_key(
    State(server): State<Server>,
    Extension(bearer): Extension<Bearer>,
    Path((site, id)): Path<(String, String)>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let vault = server.vault_for(&bearer).await?;
    let derivation: Derivation = read_json(&body)?;

    let key = vault
        .derive_key(&site, &id, &derivation.context, derivation.length)
        .await?;
    server.used_by(&bearer);

    Ok(Json(json!({"key": hex::encode(key)})))
}

async fn generate(body: Bytes) -> Result<Json<Value>, ApiError> {
    let recipe: Recipe = read_json(&body)?;

    let value = kessl_core::vault::generate(&recipe)?;

    Ok(Json(json!({"value": value})))
}

/// Pairs the new client that sends a pairing code, and gives its client token. A client that
/// reaches the server over the socket of the vault pairs itself with a name and an access, and
/// no code, because only the user of the server can open that socket. It answers while the
/// server is locked, because a client pairs before it can unlock.
async fn pair(
    State(server): State<Server>,
    Extension(via): Extension<Via>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let pairing: Pairing = read_json(&body)?;

    let paired = match (pairing, via) {
        (Pairing::Code { code }, _) => server.clients().pair(&code).await,
        (Pairing::Here { name, access }, Via::Socket) => {
            server.clients().pair_here(&name, access).await
        }
        (Pairing::Here { .. }, Via::Network) => {
            let message = "a client pairs with no pairing code only over the socket";
            return Err(ApiError::new(StatusCode::FORBIDDEN, "wrong_code", message));
        }
    };
    // Nobody has shown who asks yet, so the answer quotes no error of the storage.
    let paired = paired.map_err(|error| match error {
        Error::WrongCode | Error::ClientName => ApiError::from(error),
        _ => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "the server cannot pair the client",
        ),
    })?;

    Ok(Json(json!(paired)))
}

/// Lists the clients. A paired client obeys the lock, so the three routes of the clients need an
/// unlocked server, and a locked server asks its user for the PIN first, as for an entry.
async fn list_clients(State(server): State<Server>) -> Result<Json<Value>, ApiError> {
    let _unlocked = server.unlocked_or_ask().await?;

    let clients = server.clients().list().await?;

    Ok(Json(json!(clients)))
}

/// Makes a pairing code for a new client.
async fn add_client(
    State(server): State<Server>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let _unlocked = server.unlocked_or_ask().await?;
    let new: NewClient = read_json(&body)?;

    let pairing_code = server.clients().pairing_code(&new.name, new.access).await?;

    Ok((StatusCode::CREATED, Json(json!(pairing_code))))
}

async fn remove_client(
    State(server): State<Server>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let _unlocked = server.unlocked_or_ask().await?;

    server.clients().remove(&id).await?;

    Ok(StatusCode::NO_CONTENT)
}

async fn list_service_keys(State(server): State<Server>) -> Result<Json<Value>, ApiError> {
    let vault = server.vault().await?;

    let keys = vault.service_keys().await?;

    Ok(Json(json!(keys)))
}

/// Makes a service key that the user confirmed with the PIN, and shows it once, in the field
/// `key` of the answer. No file holds it.
///
/// It reads the body before it asks the user, because the prompt names the new key.
async fn add_service_key(
    State(server): State<Server>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let new: NewServiceKey = read_json(&body)?;
    let vault = server
        .vault_for_new_service_key(&new.name, new.access, new.pin.as_deref())
        .await?;

    let (made, key) = vault
        .add_service_key(&new.name, new.access, server.now())
        .await?;
    let mut shown = json!(made);
    shown["key"] = json!(key.to_text());

    Ok((StatusCode::CREATED, Json(shown)))
}

async fn remove_service_key(
    State(server): State<Server>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let vault = server.vault().await?;

    vault.remove_service_key(&id).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Answers one CTAP request of the bridge: `200` with the status byte, then the CBOR data. When the
/// security key stays silent, it answers `202` with no body.
#[cfg(feature = "passkey")]
async fn ctap(State(server): State<Server>, body: Bytes) -> Result<Response, ApiError> {
    let mut unlocked = server.unlocked_or_ask().await?;
    let Unlocked {
        vault,
        security_key,
        ..
    } = &mut *unlocked;

    let answer = session::answer(vault, security_key, &body, server.now()).await?;
    if answer.used_passkey {
        server.start_idle_time();
    }
    let Some(response) = answer.response else {
        return Ok(StatusCode::ACCEPTED.into_response());
    };

    Ok((
        [(header::CONTENT_TYPE, "application/octet-stream")],
        response,
    )
        .into_response())
}

/// A server without the passkey logic answers no CTAP request, and it asks for no PIN first.
#[cfg(not(feature = "passkey"))]
async fn ctap() -> ApiError {
    no_passkeys()
}

/// Reads the body of a request. The error for a body that the route does not take quotes no
/// value of the body, because a body can hold a secret or the PIN.
fn read_json<T: DeserializeOwned>(body: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|error| {
        // Only the text of a data error can quote a value, such as `invalid type: string "..."`.
        // A field that is not there has no value to quote.
        let text = error.to_string();
        let message = match error.classify() {
            Category::Data if !text.starts_with("missing field") => format!(
                "a value of the body is not what the route takes, at line {} column {}",
                error.line(),
                error.column()
            ),
            _ => text,
        };

        ApiError::new(StatusCode::BAD_REQUEST, "bad_request", message)
    })
}

/// The id of the passkey in a secret that a client sent, when the secret has that kind.
///
/// The id of a passkey entry is the hex of its credential id, and its site is the site of the
/// credential. A passkey that breaks this is one that no login finds.
#[cfg(feature = "passkey")]
fn passkey_id(site: &str, secret: &Secret) -> Result<Option<String>, ApiError> {
    let Secret::Passkey { credential } = secret else {
        return Ok(None);
    };

    match Passkey::from_bytes(credential.clone()) {
        Some(passkey) if passkey.site() == site => Ok(Some(hex::encode(passkey.id()))),
        _ => Err(invalid_passkey()),
    }
}

/// A server without the passkey logic cannot read a credential, so it takes no passkey.
#[cfg(not(feature = "passkey"))]
fn passkey_id(_: &str, secret: &Secret) -> Result<Option<String>, ApiError> {
    match secret {
        Secret::Passkey { .. } => Err(no_passkeys()),
        _ => Ok(None),
    }
}

fn invalid_passkey() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_secret",
        "the credential is no passkey of this site and id",
    )
}

#[cfg(not(feature = "passkey"))]
fn no_passkeys() -> ApiError {
    ApiError::new(
        StatusCode::NOT_IMPLEMENTED,
        "no_passkeys",
        "the server has no passkey logic: it is built without the cargo feature `passkey`",
    )
}

/// An entry as a list shows it: `id`, `site`, `name`, `kind`, `created`, and `updated`.
fn without_secret(entry: &Entry) -> Value {
    let entry = json!(entry);

    json!({
        "id": entry["id"],
        "site": entry["site"],
        "name": entry["name"],
        "kind": entry["secret"]["kind"],
        "created": entry["created"],
        "updated": entry["updated"],
    })
}
