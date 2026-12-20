//! The HTTP API of the server.

use axum::body::Bytes;
use axum::extract::{Path, Query, Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use kessl_vault::{Entry, Recipe, Secret};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::error::Category;
use serde_json::{Value, json};

use crate::passkey::Passkey;
use crate::server::{Error, Locked, Server, Token, Unlocked};
use crate::session;

const STATUS_ROUTE: &str = "/v1/status";
const CTAP_ROUTE: &str = "/v1/ctap";

/// The requests that the bridge token is good for. Every other request needs the client token.
const BRIDGE_TOKEN_REQUESTS: [(Method, &str); 2] =
    [(Method::POST, CTAP_ROUTE), (Method::GET, STATUS_ROUTE)];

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

impl From<Locked> for ApiError {
    fn from(_: Locked) -> Self {
        Self::new(StatusCode::LOCKED, "locked", "the server is locked")
    }
}

impl From<kessl_vault::Error> for ApiError {
    fn from(error: kessl_vault::Error) -> Self {
        use kessl_vault::Error;

        let (status, code) = match error {
            Error::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            Error::InvalidId => (StatusCode::BAD_REQUEST, "invalid_id"),
            Error::WrongKind => (StatusCode::BAD_REQUEST, "wrong_kind"),
            Error::InvalidSecret(_) => (StatusCode::BAD_REQUEST, "invalid_secret"),
            Error::InvalidLength => (StatusCode::BAD_REQUEST, "invalid_length"),
            Error::InvalidRecipe(_) => (StatusCode::BAD_REQUEST, "invalid_recipe"),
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

pub(crate) fn router(server: Server) -> Router {
    let token = middleware::from_fn_with_state(server.clone(), require_token);
    let idle_lock = middleware::from_fn_with_state(server.clone(), lock_if_idle);

    Router::new()
        .route(STATUS_ROUTE, get(status))
        .route("/v1/lock", post(lock))
        .route("/v1/unlock", post(unlock))
        .route("/v1/entries", get(list_entries).post(add_entry))
        .route(
            "/v1/entries/{site}/{id}",
            get(get_entry).put(replace_entry).delete(delete_entry),
        )
        .route("/v1/entries/{site}/{id}/code", post(next_code))
        .route("/v1/entries/{site}/{id}/derive", post(derive_key))
        .route("/v1/generate", post(generate))
        .route(CTAP_ROUTE, post(ctap))
        .fallback(no_such_route)
        .method_not_allowed_fallback(no_such_method)
        .layer(token)
        .layer(idle_lock)
        .with_state(server)
}

/// Locks a server whose idle time is over, before any route answers and before the check of the
/// token. Nothing runs between two requests on every host, so each request looks first.
async fn lock_if_idle(State(server): State<Server>, request: Request, next: Next) -> Response {
    server.lock_if_idle().await;

    next.run(request).await
}

/// Lets a request through when it sent a token that is good for it: the client token for every
/// request, and the bridge token for the requests in `BRIDGE_TOKEN_REQUESTS`.
async fn require_token(State(server): State<Server>, request: Request, next: Next) -> Response {
    let sent = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));

    let allowed = match sent.and_then(|sent| server.which_token(sent)) {
        Some(Token::Client) => true,
        Some(Token::Bridge) => BRIDGE_TOKEN_REQUESTS
            .iter()
            .any(|(method, path)| method == request.method() && *path == request.uri().path()),
        None => false,
    };
    if !allowed {
        return ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "the request has no token that is good for it",
        )
        .into_response();
    }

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
    Query(filter): Query<Filter>,
) -> Result<Json<Value>, ApiError> {
    let vault = server.vault().await?;

    let entries = match filter.site {
        Some(site) => vault.list(&site).await?,
        None => vault.list_all().await?,
    };
    server.start_idle_time();
    let listed = entries.iter().map(without_secret).collect();

    Ok(Json(Value::Array(listed)))
}

async fn add_entry(
    State(server): State<Server>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let vault = server.vault().await?;
    let new: NewEntry = read_json(&body)?;

    let mut entry = Entry::new(&new.site, &new.name, new.secret, server.now());
    if let Some(passkey) = passkey_in(&entry.site, &entry.secret)? {
        entry.id = hex::encode(passkey.id());
    }
    vault.put(&entry).await?;
    server.start_idle_time();

    Ok((StatusCode::CREATED, Json(without_secret(&entry))))
}

async fn get_entry(
    State(server): State<Server>,
    Path((site, id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let vault = server.vault().await?;

    let entry = vault.get(&site, &id).await?;
    server.start_idle_time();
    let mut shown = json!(entry);
    if matches!(entry.secret, Secret::Passkey { .. }) {
        shown["secret"] = json!({"kind": "passkey"});
    }

    Ok(Json(shown))
}

async fn replace_entry(
    State(server): State<Server>,
    Path((site, id)): Path<(String, String)>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let vault = server.vault().await?;
    let replacement: Replacement = read_json(&body)?;
    let passkey = passkey_in(&site, &replacement.secret)?;
    if passkey.is_some_and(|passkey| hex::encode(passkey.id()) != id) {
        return Err(invalid_passkey());
    }

    let mut entry = vault.get(&site, &id).await?;
    entry.name = replacement.name;
    entry.secret = replacement.secret;
    entry.updated = server.now();
    vault.put(&entry).await?;
    server.start_idle_time();

    Ok(Json(without_secret(&entry)))
}

async fn delete_entry(
    State(server): State<Server>,
    Path((site, id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let vault = server.vault().await?;

    vault.delete(&site, &id).await?;
    server.start_idle_time();

    Ok(StatusCode::NO_CONTENT)
}

async fn next_code(
    State(server): State<Server>,
    Path((site, id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let vault = server.vault().await?;

    let code = vault.code(&site, &id, server.now()).await?;
    server.start_idle_time();

    Ok(Json(json!({"code": code})))
}

async fn derive_key(
    State(server): State<Server>,
    Path((site, id)): Path<(String, String)>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let vault = server.vault().await?;
    let derivation: Derivation = read_json(&body)?;

    let key = vault
        .derive_key(&site, &id, &derivation.context, derivation.length)
        .await?;
    server.start_idle_time();

    Ok(Json(json!({"key": hex::encode(key)})))
}

async fn generate(body: Bytes) -> Result<Json<Value>, ApiError> {
    let recipe: Recipe = read_json(&body)?;

    let value = kessl_vault::generate(&recipe)?;

    Ok(Json(json!({"value": value})))
}

/// Answers one CTAP request of the bridge: `200` with the status byte, then the CBOR data. When the
/// security key stays silent, it answers `202` with no body.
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

/// The passkey in a secret that a client sent, when the secret has that kind.
///
/// The id of a passkey entry is the hex of its credential id, and its site is the site of the
/// credential. A passkey that breaks this is one that no login finds.
fn passkey_in(site: &str, secret: &Secret) -> Result<Option<Passkey>, ApiError> {
    let Secret::Passkey { credential } = secret else {
        return Ok(None);
    };

    match Passkey::from_bytes(credential.clone()) {
        Some(passkey) if passkey.site() == site => Ok(Some(passkey)),
        _ => Err(invalid_passkey()),
    }
}

fn invalid_passkey() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_secret",
        "the credential is no passkey of this site and id",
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
