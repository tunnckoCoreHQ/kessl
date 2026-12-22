//! The HTTP API of the server: the route table, the check of the token, and the handlers. The
//! bodies of the requests and of the answers are in `kessl_core::api`.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{
    DefaultBodyLimit, Extension, FromRequest, FromRequestParts, Path, Query, Request, State,
};
use axum::handler::Handler;
use axum::http::request::Parts;
use axum::http::{Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, delete, get, post, put};
use axum::{Json, Router};
use futures_util::StreamExt;
use kessl_core::api::{
    Derivation, DerivedKey, ErrorBody, ErrorCode, Generated, ListedEntry, MadeServiceKey,
    NewClient, NewEntry, NewServiceKey, NextCode, Pair, Replacement, ShownEntry, Status, Unlock,
};
use kessl_core::vault::{
    Access, Client, ClientAccess, Error as VaultError, Paired, PairingCode, Recipe, ServiceKey,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::error::Category;

use crate::passkey;
use crate::server::{Bearer, Error, Locked, Refusal, Server, Via};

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
        Route::post("/v1/ctap", passkey::ctap).access(Sign, None),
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
    /// What the row that takes a request needs, or `None` when no row takes it. `HEAD` is a
    /// method of its own, so no row takes it.
    fn row(&self, method: &Method, path: &str) -> Option<Needs> {
        self.routes
            .iter()
            .find(|(route_method, route_path, _)| route_method == method && fits(route_path, path))
            .map(|(_, _, needs)| *needs)
    }

    /// The answer to a request that no row takes: `405` when a row has its path with another
    /// method, else `404`.
    fn no_route(&self, path: &str) -> ApiError {
        match self
            .routes
            .iter()
            .any(|(_, route_path, _)| fits(route_path, path))
        {
            true => ApiError::new(
                ErrorCode::MethodNotAllowed,
                "the route does not take this method",
            ),
            false => ApiError::new(ErrorCode::NotFound, "no such route"),
        }
    }
}

/// True when the path of a request fits the path of a route. A segment `{name}` of the route
/// fits any one segment of the request that is not empty, so a path with an empty segment fits
/// no route.
fn fits(route_path: &str, path: &str) -> bool {
    let (route_segments, segments) = (route_path.split('/'), path.split('/'));

    route_segments.clone().count() == segments.clone().count()
        && route_segments
            .zip(segments)
            .all(|(route_segment, segment)| {
                route_segment == segment || (route_segment.starts_with('{') && !segment.is_empty())
            })
}

/// An error of the API: its code, which gives its status, and its message.
pub(crate) struct ApiError {
    code: ErrorCode,
    message: String,
}

impl ApiError {
    pub(crate) fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.code.status()).expect("an error code has a status");

        (status, Json(ErrorBody::new(self.code, self.message))).into_response()
    }
}

impl From<Error> for ApiError {
    fn from(error: Error) -> Self {
        let code = match error {
            Error::PinNeeded => ErrorCode::PinNeeded,
            Error::WrongPin => ErrorCode::WrongPin,
            Error::NotConfirmed => ErrorCode::NotConfirmed,
            Error::PinInRequest => ErrorCode::BadRequest,
            _ => ErrorCode::Internal,
        };

        Self::new(code, error.to_string())
    }
}

impl From<Locked> for ApiError {
    fn from(_: Locked) -> Self {
        Self::new(ErrorCode::Locked, "the server is locked")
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

        let code = match error {
            Error::NotFound => ErrorCode::NotFound,
            Error::Exists => ErrorCode::Exists,
            Error::InvalidId => ErrorCode::InvalidId,
            Error::WrongKind => ErrorCode::WrongKind,
            Error::InvalidSecret(_) => ErrorCode::InvalidSecret,
            Error::InvalidLength => ErrorCode::InvalidLength,
            Error::InvalidRecipe(_) => ErrorCode::InvalidRecipe,
            Error::NoServiceKey => ErrorCode::NotFound,
            Error::NameTaken => ErrorCode::NameTaken,
            Error::InvalidClientName => ErrorCode::InvalidName,
            Error::WrongCode => ErrorCode::WrongCode,
            Error::NoClient => ErrorCode::NotFound,
            _ => ErrorCode::Internal,
        };

        Self::new(code, error.to_string())
    }
}

/// The query of `GET /v1/entries`: the site of the entries to list, or none for every site.
#[derive(Deserialize)]
struct Filter {
    site: Option<String>,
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

    // The check of the token answers every request that no row takes, so the router sees only
    // the requests of its routes.
    router
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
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

/// Reads the rest of a request that no handler reads, up to [`BODY_LIMIT`]. A server that answers
/// first closes the connection, and a client that still sends its body then sees a broken
/// connection in place of the answer.
async fn read_to_its_end(request: Request) {
    let mut body = request.into_body().into_data_stream();
    let mut length = 0;
    while let Some(Ok(part)) = body.next().await {
        length += part.len();
        if length > BODY_LIMIT {
            return;
        }
    }
}

// @lat: [[server#The bearer of a request]]
/// Lets a request through when it sent a client token or a service key that is good for its
/// route, as the route table names it. The route of the pairing reads no token, because a new
/// client has none yet.
///
/// A request that no row takes needs what a row that names no access needs, so only a client
/// with the access `full` learns that a route or a method is not there.
///
/// The handler gets what the request sent as a `Bearer`.
async fn require_token(
    State(check): State<TokenCheck>,
    mut request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_owned();
    let row = check.row(request.method(), &path);
    if let Some(Needs::NoToken) = row {
        return next.run(request).await;
    }
    let needs = row.unwrap_or(Needs::FULL);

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
            read_to_its_end(request).await;
            return ApiError::new(
                ErrorCode::Internal,
                "the server cannot check the client token or the service key",
            )
            .into_response();
        }
    };

    let Some(bearer) = bearer.filter(|bearer| needs.allow(bearer)) else {
        read_to_its_end(request).await;
        return ApiError::new(
            ErrorCode::Unauthorized,
            "the request has no token that is good for it",
        )
        .into_response();
    };
    if row.is_none() {
        read_to_its_end(request).await;
        return check.no_route(&path).into_response();
    }

    request.extensions_mut().insert(bearer);
    next.run(request).await
}

/// Says if the server is locked, and when a server with an idle lock locks itself. A request for
/// the status is no use of an entry.
async fn status(State(server): State<Server>) -> Json<Status> {
    let Ok(unlocked) = server.unlocked().await else {
        return Json(Status {
            locked: true,
            locks_at: None,
        });
    };

    let locks_at = server
        .locks_at(&unlocked)
        .map(|locks_at| locks_at.as_secs());

    Json(Status {
        locked: false,
        locks_at,
    })
}

async fn lock(State(server): State<Server>) -> StatusCode {
    server.lock().await;

    StatusCode::NO_CONTENT
}

async fn unlock(
    State(server): State<Server>,
    RequestBody(body): RequestBody,
) -> Result<StatusCode, ApiError> {
    let pin = match body.is_empty() {
        true => None,
        false => read_json::<Unlock>(&body)?.pin,
    };

    server.unlock(pin.as_deref()).await.map_err(|error| {
        let code = match error {
            Error::PinNeeded => ErrorCode::PinNeeded,
            Error::WrongPin => ErrorCode::WrongPin,
            _ => ErrorCode::UnlockFailed,
        };

        ApiError::new(code, error.to_string())
    })?;

    Ok(StatusCode::NO_CONTENT)
}

async fn list_entries(
    State(server): State<Server>,
    Extension(bearer): Extension<Bearer>,
    QueryOf(filter): QueryOf<Filter>,
) -> Result<Json<Vec<ListedEntry>>, ApiError> {
    let vault = server.vault_for(&bearer).await?;

    let entries = match filter.site {
        Some(site) => vault.list(&site).await?,
        None => vault.list_all().await?,
    };
    server.used_by(&bearer);

    Ok(Json(entries.iter().map(ListedEntry::of).collect()))
}

async fn add_entry(
    State(server): State<Server>,
    Extension(bearer): Extension<Bearer>,
    RequestBody(body): RequestBody,
) -> Result<(StatusCode, Json<ListedEntry>), ApiError> {
    let vault = server.vault_for(&bearer).await?;
    let new: NewEntry = read_json(&body)?;
    if new.site.is_empty() {
        return Err(ApiError::new(
            ErrorCode::BadRequest,
            "the entry has an empty site: an entry is named <site>/<name>",
        ));
    }
    kessl_core::vault::check_secret(&new.secret)?;

    let entry = passkey::new_entry(new, server.now())?;
    vault.put(&entry).await?;
    server.used_by(&bearer);

    Ok((StatusCode::CREATED, Json(ListedEntry::of(&entry))))
}

async fn get_entry(
    State(server): State<Server>,
    Extension(bearer): Extension<Bearer>,
    PathOf((site, id)): PathOf<(String, String)>,
) -> Result<Json<ShownEntry>, ApiError> {
    let vault = server.vault_for(&bearer).await?;

    let entry = vault.get(&site, &id).await?;
    server.used_by(&bearer);

    Ok(Json(passkey::shown(entry)))
}

async fn replace_entry(
    State(server): State<Server>,
    Extension(bearer): Extension<Bearer>,
    PathOf((site, id)): PathOf<(String, String)>,
    RequestBody(body): RequestBody,
) -> Result<Json<ListedEntry>, ApiError> {
    let vault = server.vault_for(&bearer).await?;
    let replacement: Replacement = read_json(&body)?;
    kessl_core::vault::check_secret(&replacement.secret)?;
    passkey::check_replacement(&site, &id, &replacement.secret)?;

    // Another writer can change the entry between the read and the write. Then the vault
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

    Ok(Json(ListedEntry::of(&entry)))
}

async fn delete_entry(
    State(server): State<Server>,
    Extension(bearer): Extension<Bearer>,
    PathOf((site, id)): PathOf<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let vault = server.vault_for(&bearer).await?;

    vault.delete(&site, &id).await?;
    server.used_by(&bearer);

    Ok(StatusCode::NO_CONTENT)
}

async fn next_code(
    State(server): State<Server>,
    Extension(bearer): Extension<Bearer>,
    PathOf((site, id)): PathOf<(String, String)>,
) -> Result<Json<NextCode>, ApiError> {
    let vault = server.vault_for(&bearer).await?;

    let code = vault.code(&site, &id, server.now()).await?;
    server.used_by(&bearer);

    Ok(Json(NextCode { code }))
}

async fn derive_key(
    State(server): State<Server>,
    Extension(bearer): Extension<Bearer>,
    PathOf((site, id)): PathOf<(String, String)>,
    RequestBody(body): RequestBody,
) -> Result<Json<DerivedKey>, ApiError> {
    let vault = server.vault_for(&bearer).await?;
    let derivation: Derivation = read_json(&body)?;

    let key = vault
        .derive_key(&site, &id, &derivation.context, derivation.length)
        .await?;
    server.used_by(&bearer);

    Ok(Json(DerivedKey {
        key: hex::encode(key),
    }))
}

async fn generate(RequestBody(body): RequestBody) -> Result<Json<Generated>, ApiError> {
    let recipe: Recipe = read_json(&body)?;

    let value = kessl_core::vault::generate(&recipe)?;

    Ok(Json(Generated { value }))
}

/// Pairs the new client that sends a pairing code, and gives its client token. A client that
/// reaches the server over the socket of the vault pairs itself with a name and an access, and
/// no code, because only the user of the server can open that socket. It answers while the
/// server is locked, because a client pairs before it can unlock.
async fn pair(
    State(server): State<Server>,
    Extension(via): Extension<Via>,
    RequestBody(body): RequestBody,
) -> Result<Json<Paired>, ApiError> {
    let pair: Pair = read_json(&body)?;

    let paired = match (pair, via) {
        (Pair::Code { code }, _) => server.clients().pair(&code, server.now()).await,
        (Pair::Here { name, access }, Via::Socket) => {
            server
                .clients()
                .pair_here(&name, access, server.now())
                .await
        }
        (Pair::Here { .. }, Via::Network) => {
            let message = "a client pairs with no pairing code only over the socket";
            return Err(ApiError::new(ErrorCode::WrongCode, message));
        }
    };
    // Nobody has shown who asks yet, so the answer quotes no error of the storage.
    let paired = paired.map_err(|error| match error {
        VaultError::WrongCode | VaultError::InvalidClientName => ApiError::from(error),
        _ => ApiError::new(ErrorCode::Internal, "the server cannot pair the client"),
    })?;

    Ok(Json(paired))
}

/// Lists the clients. A paired client obeys the lock, so the three routes of the clients need an
/// unlocked server, and a locked server asks its user for the PIN first, as for an entry.
async fn list_clients(State(server): State<Server>) -> Result<Json<Vec<Client>>, ApiError> {
    let _unlocked = server.unlocked_or_ask().await?;

    let clients = server.clients().list(server.now()).await?;

    Ok(Json(clients))
}

/// Makes a pairing code for a new client.
async fn add_client(
    State(server): State<Server>,
    RequestBody(body): RequestBody,
) -> Result<(StatusCode, Json<PairingCode>), ApiError> {
    let _unlocked = server.unlocked_or_ask().await?;
    let new: NewClient = read_json(&body)?;

    let now = server.now();
    let pairing_code = server
        .clients()
        .pairing_code(&new.name, new.access, now)
        .await?;

    Ok((StatusCode::CREATED, Json(pairing_code)))
}

async fn remove_client(
    State(server): State<Server>,
    PathOf(id): PathOf<String>,
) -> Result<StatusCode, ApiError> {
    let _unlocked = server.unlocked_or_ask().await?;

    server.clients().remove(&id).await?;

    Ok(StatusCode::NO_CONTENT)
}

async fn list_service_keys(
    State(server): State<Server>,
) -> Result<Json<Vec<ServiceKey>>, ApiError> {
    let vault = server.vault().await?;

    let keys = vault.service_keys().await?;

    Ok(Json(keys))
}

/// Makes a service key that the user confirmed with the PIN, and shows it once, in the field
/// `key` of the answer. No file holds it.
///
/// It reads the body before it asks the user, because the prompt names the new key.
async fn add_service_key(
    State(server): State<Server>,
    RequestBody(body): RequestBody,
) -> Result<(StatusCode, Json<MadeServiceKey>), ApiError> {
    let new: NewServiceKey = read_json(&body)?;
    let vault = server
        .vault_for_new_service_key(&new.name, new.access, new.pin.as_deref())
        .await?;

    let (service_key, key) = vault
        .add_service_key(&new.name, new.access, server.now())
        .await?;
    let made = MadeServiceKey {
        service_key,
        key: key.to_text(),
    };

    Ok((StatusCode::CREATED, Json(made)))
}

async fn remove_service_key(
    State(server): State<Server>,
    PathOf(id): PathOf<String>,
) -> Result<StatusCode, ApiError> {
    let vault = server.vault().await?;

    vault.remove_service_key(&id).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// The longest body that the server reads: 2 MiB. A longer one gets `too_large`.
const BODY_LIMIT: usize = 2 * 1024 * 1024;

// @lat: [[overview#The contract of the HTTP API]]
/// The body of a request, as bytes. A body over [`BODY_LIMIT`] gets `too_large`, and a body
/// that cannot be read gets `bad_request`, both as the JSON of an error.
pub(crate) struct RequestBody(pub(crate) Bytes);

impl<S: Send + Sync> FromRequest<S> for RequestBody {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, ApiError> {
        match Bytes::from_request(request, state).await {
            Ok(bytes) => Ok(Self(bytes)),
            Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => Err(
                ApiError::new(ErrorCode::TooLarge, "the body is longer than 2 MiB"),
            ),
            Err(_) => Err(ApiError::new(
                ErrorCode::BadRequest,
                "the body cannot be read",
            )),
        }
    }
}

/// The segments of the path that a route names, such as the site and the id of an entry. A
/// segment that is no text gets `bad_request` as the JSON of an error, and the message quotes no
/// part of the path.
pub(crate) struct PathOf<T>(pub(crate) T);

impl<T: DeserializeOwned + Send, S: Send + Sync> FromRequestParts<S> for PathOf<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        match Path::<T>::from_request_parts(parts, state).await {
            Ok(Path(value)) => Ok(Self(value)),
            Err(_) => Err(ApiError::new(
                ErrorCode::BadRequest,
                "the path cannot be read",
            )),
        }
    }
}

/// The query of a request. A query that cannot be read, such as one that names a field twice,
/// gets `bad_request` as the JSON of an error.
pub(crate) struct QueryOf<T>(pub(crate) T);

impl<T: DeserializeOwned, S: Send + Sync> FromRequestParts<S> for QueryOf<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(value)) => Ok(Self(value)),
            Err(_) => Err(ApiError::new(
                ErrorCode::BadRequest,
                "the query cannot be read",
            )),
        }
    }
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

        ApiError::new(ErrorCode::BadRequest, message)
    })
}
