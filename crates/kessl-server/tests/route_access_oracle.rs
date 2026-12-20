//! This oracle owns who may call which route: the status and the error code that
//! `Server::router` gives each request, by its method, its path, its bearer, and the way it
//! came, and which client a pairing adds. It owns the route table and the check of the token in
//! `src/api.rs`, the route of the pairing, and `Server::bearer`.
//!
//! ```text
//! GET  /v1/entries/example.com/00ff  with a read service key  // past the check, to the entry route
//! PUT  /v1/entries/example.com/00ff  with a read service key  // 401 unauthorized
//! GET  /v1/entries/example.com/      with a read service key  // 401 unauthorized
//! GET  /v1/entries/example.com/      with a full client       // 404 not_found, no such route
//! HEAD /v1/status                    with a full client       // 405 method_not_allowed
//! POST /v1/pair {"name", "access"}   over the network         // 403 wrong_code, no client
//! ```
//!
//! A read service key may read `/v1/entries/example.com/00ff`. What does it get for
//! `/v1/entries/example.com/`, whose id is empty? Not "no such route": only the owner's `full`
//! client learns that a route is not there, so the key gets the same `401` as a key that may
//! read nothing.
//!
//! Three parts decide each answer. The table is one row for each route: a method, a path, and
//! the bearers that it names. A `full` client is named by every row, and `POST /v1/pair` names
//! every bearer. The default is what a request that no row takes needs: what a row that names
//! no access needs, a `full` client. The bearer is what the request sent: a client token of
//! `full` or `sign`, a service key of `read` or `write`, or nothing that is either, such as no
//! token, an unknown token, or the token of a removed client or service key.
//!
//! A row takes a request when the method is the method of the row, and each segment of the
//! path before the query is the segment of the row, or any segment that is not empty where the
//! row has `{site}` or `{id}`. A path with an empty segment, such as a doubled or a trailing
//! slash, is no route. `HEAD` is a method of its own, so no row takes it.
//!
//! - Access by the table. For every request that a row takes and every bearer, the answer is
//!   `401` with `unauthorized` exactly when the row does not name the bearer, the same answer
//!   for every such bearer. A bearer that the row names reaches the route: it gets no `401`, no
//!   `405`, and not the `404` of a missing route.
//! - No route, owner only. For every request that no row takes, a `full` client gets `404`
//!   with `not_found` when no row has the path, and `405` with `method_not_allowed` when a row
//!   has the path with another method. Every other bearer gets `401` with `unauthorized`.
//! - Pairing. For every `POST /v1/pair` with a name and an access and no code, a request over
//!   the network gets `403` with `wrong_code`. Over the socket, a name of 1 to 64 characters
//!   with no control character gets `200` and pairs one client with that name and access, and
//!   any other name gets `400` with `invalid_name`. A code that no waiting client holds gets
//!   `403` with `wrong_code` either way. Only a `200` pairs a client.
//! - No panic. For every request, the router gives an answer and does not panic.
//!
//! The model reads the method, the path, the bearer, the way, and the body of each request,
//! and nothing that the server gave. The histories build paths from the templates of the table
//! with generated segments: empty, plain, lowercase hex, percent-encoded bytes, and letters
//! outside ASCII. Then they bend some of them: a slash added or doubled, a segment dropped,
//! added, or in uppercase, a query appended. Other paths are free sequences of the words of
//! the API. A pairing sends a name, which is empty, too long, or holds a control character
//! one time in five, or a code: any text, the token of a paired client, or the id of a waiting
//! client with the wrong rest. Constructed histories send every row with every bearer, the
//! empty id and the empty site, `HEAD` of every `GET` row, and each kind of pairing both ways.
//! The driver makes a new vault with no PIN in the memory of the process for each history,
//! pairs a `full` and a `sign` client, makes a `read` and a `write` service key, removes one
//! more client and one more service key, and makes a pairing code that no request sends. Then
//! it sends each request through the router in process and records the status and the fields
//! `error` and `message` of the body. For a pairing it also records the clients that the
//! request added, from `Clients::list`. The check compares each answer under its law. It tells
//! the `404` of a missing route by its message, "no such route", or by a body with no error
//! code, because a route answers `404` with `not_found` for a missing entry too, and every
//! error of a route has a code. An answer to `HEAD` carries no content on the wire, so for one
//! with no body the check compares the status alone.
//!
//! This oracle says nothing about the answer of a route past the check, which belongs to its
//! handler. The bodies are empty, or the JSON of a pairing. No history sends a code that a
//! client once held, used or ended, because the clock of a history stands still and no request
//! pairs with a code that works. The vault has no PIN and the server no prompt, so no request
//! waits for one. The storage is the memory of the process, which never fails, so the answer
//! of a server that cannot read its clients is outside these laws. The route `POST /v1/init`
//! of a Worker is outside them too, because it is not in the router of `Server::router`.

mod common;

use std::collections::BTreeSet;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{NOW, TestHost};
use kessl_core::vault::{Client, ClientAccess};
use kessl_server::Via;
use orckales_core::proptest::prelude::*;
use orckales_core::serde_json::{Value, json};
use orckales_core::{
    Histories, HistoryRef, Law, Observation, Observer, Oracle, Property, Trace, Verdict, caught,
    differs, oracle_property, violation,
};
use tower::ServiceExt;

const ACCESS_BY_THE_TABLE: &str = "access by the table";
const NO_ROUTE_OWNER_ONLY: &str = "no route, owner only";
const PAIRING: &str = "pairing";
const NO_PANIC: &str = "no panic";

const REFUSED_BY_ITS_ROW: &str = "refused by its row";
const LET_IN_BY_ITS_ROW: &str = "let in by its row";
const NO_ROUTE_FOR_THE_OWNER: &str = "no route for the owner";
const NO_ROUTE_FOR_ANOTHER_BEARER: &str = "no route for another bearer";
const AN_EMPTY_SEGMENT: &str = "an empty segment";
const HEAD_OF_A_GET_ROW: &str = "HEAD of a GET row";
const PAIRING_OVER_THE_SOCKET: &str = "pairing over the socket";
const PAIRING_OVER_THE_NETWORK: &str = "pairing over the network";
const A_REFUSED_NAME: &str = "a refused name over the socket";
const A_CODE_NO_CLIENT_HOLDS: &str = "a code that no waiting client holds";

/// What a request sends as its token. The model aligns with `Bearer` of the server for `Full`,
/// `Sign`, `Read`, and `Write`, and adds the bearers that are no bearer of the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    /// No header `Authorization`.
    Nothing,
    /// A text that is no client token and no service key.
    Unknown,
    /// The client token of a client that the storage no longer holds.
    RemovedClient,
    /// A service key whose file the storage no longer holds.
    RemovedKey,
    Full,
    Sign,
    Read,
    Write,
}

const EVERY_SENT: [Sent; 8] = [
    Sent::Nothing,
    Sent::Unknown,
    Sent::RemovedClient,
    Sent::RemovedKey,
    Sent::Full,
    Sent::Sign,
    Sent::Read,
    Sent::Write,
];

/// The way a request came, as the host tells the router.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    Socket,
    Network,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Payload {
    Empty,
    /// The body of a pairing with no code: `{"name", "access"}`, with `full` or `sign`.
    PairHere {
        name: String,
        access: &'static str,
    },
    /// The body of a pairing with a code, `{"code"}`, that no waiting client holds.
    PairCode(Code),
}

/// A pairing code that no waiting client holds.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Code {
    /// Any text.
    Text(String),
    /// The client token of the paired `full` client, whose id it starts with.
    TokenOfAClient,
    /// The id of the waiting client, then hex that is not the rest of its code.
    WrongRest(String),
}

#[derive(Clone, Debug)]
struct Call {
    method: &'static str,
    path: String,
    sent: Sent,
    way: Way,
    payload: Payload,
}

/// The table of `docs/reference/api.md`, the sections "Tokens" and "Routes": the method, the
/// path, and the bearers that the row names besides a `full` client, which every row names.
/// The row of `POST /v1/pair` names every bearer, also no token at all.
const TABLE: &[(&str, &str, &[Sent])] = &[
    ("GET", "/v1/status", &[Sent::Sign, Sent::Read, Sent::Write]),
    ("POST", "/v1/lock", &[]),
    ("POST", "/v1/unlock", &[]),
    ("POST", "/v1/pair", &EVERY_SENT),
    ("GET", "/v1/clients", &[]),
    ("POST", "/v1/clients", &[]),
    ("DELETE", "/v1/clients/{id}", &[]),
    ("GET", "/v1/entries", &[Sent::Read, Sent::Write]),
    ("POST", "/v1/entries", &[Sent::Write]),
    ("GET", "/v1/entries/{site}/{id}", &[Sent::Read, Sent::Write]),
    ("PUT", "/v1/entries/{site}/{id}", &[Sent::Write]),
    ("DELETE", "/v1/entries/{site}/{id}", &[Sent::Write]),
    (
        "POST",
        "/v1/entries/{site}/{id}/code",
        &[Sent::Read, Sent::Write],
    ),
    (
        "POST",
        "/v1/entries/{site}/{id}/derive",
        &[Sent::Read, Sent::Write],
    ),
    ("POST", "/v1/generate", &[Sent::Read, Sent::Write]),
    ("GET", "/v1/service-keys", &[]),
    ("POST", "/v1/service-keys", &[]),
    ("DELETE", "/v1/service-keys/{id}", &[]),
    ("POST", "/v1/ctap", &[Sent::Sign]),
];

const METHODS: [&str; 7] = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

/// The words of the paths of the API, for paths that no template builds.
const WORDS: [&str; 16] = [
    "v1",
    "V1",
    "status",
    "entries",
    "clients",
    "service-keys",
    "pair",
    "ctap",
    "lock",
    "unlock",
    "generate",
    "code",
    "derive",
    "example.com",
    "00ff",
    "",
];

/// What the model owes one request.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Owed {
    /// `401` with `unauthorized`, under the law that decides it.
    Refusal(&'static str),
    /// Past the check, to the route: no `401`, no `405`, and not the `404` of a missing route.
    Reached,
    /// The answer of a missing route to a `full` client: `404` or `405`.
    NoRoute(u16),
    /// `200`, and one new client with this name and this access.
    Paired { name: String, access: &'static str },
    /// `403` with `wrong_code`, and no new client.
    WrongCode,
    /// `400` with `invalid_name`, and no new client.
    InvalidName,
}

/// The segments of a path before its query, without the slash that starts it.
fn segments(path: &str) -> Vec<&str> {
    let path = path.split('?').next().unwrap_or_default();

    path.strip_prefix('/').unwrap_or(path).split('/').collect()
}

/// True when a template of the table takes a path. A `{name}` segment takes any one segment
/// that is not empty. Decision by Charlike Mike Reagent (GitHub tunnckoCore), 2026-12-20: a path
/// with an empty segment is no route.
fn takes(template: &str, path: &str) -> bool {
    let (row, request) = (segments(template), segments(path));

    row.len() == request.len()
        && row
            .iter()
            .zip(&request)
            .all(|(row, request)| !request.is_empty() && (row == request || row.starts_with('{')))
}

/// The row of the table that takes a request, by its method and its path. Decision by Charlike
/// Mike Reagent (GitHub tunnckoCore), 2026-12-20: `HEAD` is a method of its own, so no row takes
/// it.
fn row_of(
    method: &str,
    path: &str,
) -> Option<&'static (&'static str, &'static str, &'static [Sent])> {
    TABLE
        .iter()
        .find(|(row_method, template, _)| *row_method == method && takes(template, path))
}

fn owed(call: &Call) -> Owed {
    let Some((_, template, named)) = row_of(call.method, &call.path) else {
        // A request that no row takes needs a `full` client, as a row that names no access.
        if call.sent != Sent::Full {
            return Owed::Refusal(NO_ROUTE_OWNER_ONLY);
        }
        let has_path = TABLE
            .iter()
            .any(|(_, template, _)| takes(template, &call.path));
        return Owed::NoRoute(if has_path { 405 } else { 404 });
    };

    if call.sent != Sent::Full && !named.contains(&call.sent) {
        return Owed::Refusal(ACCESS_BY_THE_TABLE);
    }

    match (&call.payload, *template == "/v1/pair", call.way) {
        (Payload::PairHere { .. }, true, Way::Network) | (Payload::PairCode(_), true, _) => {
            Owed::WrongCode
        }
        (Payload::PairHere { name, access }, true, Way::Socket) if is_client_name(name) => {
            Owed::Paired {
                name: name.clone(),
                access,
            }
        }
        (Payload::PairHere { .. }, true, Way::Socket) => Owed::InvalidName,
        _ => Owed::Reached,
    }
}

/// True for a name that a client may have: from 1 to 64 characters, and no control character
/// (docs/reference/api.md, "Errors", `invalid_name`).
fn is_client_name(name: &str) -> bool {
    (1..=64).contains(&name.chars().count()) && !name.chars().any(char::is_control)
}

/// The status and the error code that `owed` describes, or `None` for an owed answer that is
/// not one value.
fn owed_answer(owed: &Owed) -> Option<Value> {
    let (status, error) = match owed {
        Owed::Refusal(_) => (401, "unauthorized"),
        Owed::NoRoute(404) => (404, "not_found"),
        Owed::NoRoute(_) => (405, "method_not_allowed"),
        Owed::WrongCode => (403, "wrong_code"),
        Owed::InvalidName => (400, "invalid_name"),
        Owed::Reached | Owed::Paired { .. } => return None,
    };

    Some(json!({"status": status, "error": error}))
}

/// The status and the error code of a recorded answer.
fn status_and_error(answer: &Value) -> Value {
    json!({"status": answer["status"], "error": answer["error"]})
}

/// Compares a recorded answer with the owed status and error code. An answer to `HEAD` carries
/// no content on the wire (RFC 9110, section 9.3.2), so an answer to `HEAD` with no body owes
/// the status alone, and one with a body owes the error code too.
fn differs_from(method: &str, law: &str, answer: &Value, owed: &Value) -> Verdict {
    if method == "HEAD" && answer["error"].is_null() {
        return differs("answer", law, &answer["status"], &owed["status"]);
    }

    differs("answer", law, status_and_error(answer), owed)
}

/// The `404` of a missing route says so, "the API has no such route" (docs/reference/api.md,
/// "Errors"). A route answers `404` with `not_found` for a missing entry too, so the message
/// tells the two apart. Every error of a route has a code, so a `404` with no code is no answer
/// of a route either.
fn is_missing_route(answer: &Value) -> bool {
    let says_so = answer["message"] == json!("no such route") || answer["error"].is_null();

    answer["status"] == json!(404) && says_so
}

fn law_of(owed: &Owed) -> &'static str {
    match owed {
        Owed::Refusal(law) => law,
        Owed::Reached => ACCESS_BY_THE_TABLE,
        Owed::NoRoute(_) => NO_ROUTE_OWNER_ONLY,
        Owed::Paired { .. } | Owed::WrongCode | Owed::InvalidName => PAIRING,
    }
}

/// True when a path would fit a template if an empty segment could stand for `{site}` or
/// `{id}`: the edge of the decision on empty segments.
fn fits_with_an_empty_value(path: &str) -> bool {
    TABLE.iter().any(|(_, template, _)| {
        let (row, request) = (segments(template), segments(path));
        row.len() == request.len()
            && request.iter().any(|segment| segment.is_empty())
            && row
                .iter()
                .zip(&request)
                .all(|(row, request)| row == request || row.starts_with('{'))
    })
}

struct RouteAccess;

impl Oracle for RouteAccess {
    type History = Vec<Call>;
    type Expected = Vec<Owed>;

    fn model(&self, calls: &Vec<Call>, _trace: &Trace) -> Vec<Owed> {
        calls.iter().map(owed).collect()
    }

    fn driver(&self, calls: &Vec<Call>, observe: &mut Observer) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime on this thread");
        let machine = runtime.block_on(Machine::new());

        for call in calls {
            match caught(|| runtime.block_on(machine.send(call))) {
                Ok((answer, added)) => {
                    observe.observe("answer", answer);
                    if let Some(added) = added {
                        observe.observe("added", added);
                    }
                }
                Err(panic) => {
                    observe.observe("panic", panic);
                    return;
                }
            }
        }
    }

    fn check(&self, calls: &Vec<Call>, trace: &Trace, expected: &Vec<Owed>) -> Verdict {
        let mut verdict = differs("panic", NO_PANIC, trace.first("panic"), None::<&str>);
        let answers = trace.at("answer");
        let mut added = trace.at("added").into_iter();
        // The first refusal with a body, which every other refusal with a body must equal.
        let mut first_refusal: Option<&Value> = None;

        for (index, (call, owed)) in calls.iter().zip(expected).enumerate() {
            let law = law_of(owed);
            let Some(answer) = answers.get(index).copied() else {
                return verdict.and(|| violation("answer", law, "a request got no answer"));
            };
            let request = format!(
                "{} {} with {:?} over {:?}",
                call.method, call.path, call.sent, call.way
            );

            verdict = verdict.and(|| match (owed, owed_answer(owed)) {
                (Owed::Refusal(_), Some(owed)) if call.method != "HEAD" => {
                    let same = *first_refusal.get_or_insert(answer);
                    differs_from(call.method, law, answer, &owed)
                        .and(|| differs("answer", law, answer, same))
                }
                (Owed::NoRoute(404), Some(owed)) if call.method != "HEAD" => {
                    differs_from(call.method, law, answer, &owed).and(|| {
                        match is_missing_route(answer) {
                            true => Verdict::Pass,
                            false => violation(
                                "answer",
                                law,
                                &format!("{request} reached a route: {answer}"),
                            ),
                        }
                    })
                }
                (Owed::WrongCode | Owed::InvalidName, Some(owed)) => {
                    differs_from(call.method, law, answer, &owed)
                        .and(|| differs("added", law, added.next(), Some(json!([]))))
                }
                (_, Some(owed)) => differs_from(call.method, law, answer, &owed),
                (Owed::Paired { name, access }, None) => {
                    differs("answer", law, &answer["status"], json!(200))
                        .and(|| differs("added", law, added.next(), Some(json!([[name, access]]))))
                }
                _ => check_reached(answer, &request),
            });
        }

        verdict
    }

    fn reached(&self, calls: &Vec<Call>, _trace: &Trace, expected: &Vec<Owed>) -> Vec<String> {
        let mut states = BTreeSet::new();
        for (call, owed) in calls.iter().zip(expected) {
            let state = match owed {
                Owed::Refusal(law) if *law == ACCESS_BY_THE_TABLE => REFUSED_BY_ITS_ROW,
                Owed::Refusal(_) => NO_ROUTE_FOR_ANOTHER_BEARER,
                Owed::Reached => LET_IN_BY_ITS_ROW,
                Owed::NoRoute(_) => NO_ROUTE_FOR_THE_OWNER,
                Owed::Paired { .. } => PAIRING_OVER_THE_SOCKET,
                Owed::WrongCode if matches!(call.payload, Payload::PairCode(_)) => {
                    A_CODE_NO_CLIENT_HOLDS
                }
                Owed::WrongCode => PAIRING_OVER_THE_NETWORK,
                Owed::InvalidName => A_REFUSED_NAME,
            };
            states.insert(state);
            if fits_with_an_empty_value(&call.path) {
                states.insert(AN_EMPTY_SEGMENT);
            }
            if call.method == "HEAD" && row_of("GET", &call.path).is_some() {
                states.insert(HEAD_OF_A_GET_ROW);
            }
        }

        states.into_iter().map(str::to_owned).collect()
    }
}

/// The law "access by the table" for a bearer that the row names: the request reached its
/// route, so the answer is no `401`, no `405`, and not the `404` of a missing route.
fn check_reached(answer: &Value, request: &str) -> Verdict {
    let status = &answer["status"];

    if *status == json!(401) || *status == json!(405) || is_missing_route(answer) {
        let difference = format!("{request} did not reach its route: {answer}");
        return violation("answer", ACCESS_BY_THE_TABLE, &difference);
    }

    Verdict::Pass
}

/// A new vault with its bearers, and the two routers of one server: over the socket and over the
/// network.
struct Machine {
    host: TestHost,
    socket: Router,
    network: Router,
    full: String,
    sign: String,
    removed_client: String,
    read: String,
    write: String,
    removed_key: String,
    /// The id of a client whose pairing code waits, and that no request sends.
    waiting: String,
}

impl Machine {
    async fn new() -> Self {
        let host = TestHost::init(None).await;
        let full = host.pair(ClientAccess::Full).await;
        let sign = host.pair(ClientAccess::Sign).await;
        let removed_client = host.pair(ClientAccess::Full).await;
        host.clients().remove(&removed_client[..16]).await.unwrap();
        let waiting = host
            .clients()
            .pairing_code("waiting", ClientAccess::Full, NOW)
            .await
            .unwrap()
            .client
            .id;

        let server = host.server(None, None);
        server.unlock(None).await.unwrap();
        let socket = server.router(Via::Socket);
        let network = server.router(Via::Network);

        let mut machine = Self {
            host,
            socket,
            network,
            full,
            sign,
            removed_client,
            read: String::new(),
            write: String::new(),
            removed_key: String::new(),
            waiting,
        };
        machine.read = machine.service_key("read").await.0;
        machine.write = machine.service_key("write").await.0;
        let (removed_key, id) = machine.service_key("removed").await;
        let path = format!("/v1/service-keys/{id}");
        let (status, _) = machine
            .exchange(
                Method::DELETE,
                &path,
                Some(&machine.full.clone()),
                Way::Socket,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        machine.removed_key = removed_key;

        machine
    }

    /// Makes a service key as the `full` client, and gives the key and its id.
    async fn service_key(&self, access: &str) -> (String, String) {
        let name = if access == "removed" {
            "removed"
        } else {
            access
        };
        let access = if access == "removed" { "read" } else { access };
        let body = json!({"name": name, "access": access}).to_string();
        let (status, made) = self
            .exchange(
                Method::POST,
                "/v1/service-keys",
                Some(&self.full),
                Way::Socket,
                Some(body),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
        let made: Value = orckales_core::serde_json::from_slice(&made).unwrap();

        let text = |field: &str| made[field].as_str().unwrap().to_owned();
        (text("key"), text("id"))
    }

    fn token(&self, sent: Sent) -> Option<&str> {
        match sent {
            Sent::Nothing => None,
            Sent::Unknown => Some("0123456789abcdef0123456789abcdef"),
            Sent::RemovedClient => Some(&self.removed_client),
            Sent::RemovedKey => Some(&self.removed_key),
            Sent::Full => Some(&self.full),
            Sent::Sign => Some(&self.sign),
            Sent::Read => Some(&self.read),
            Sent::Write => Some(&self.write),
        }
    }

    async fn exchange(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        way: Way,
        body: Option<String>,
    ) -> (StatusCode, Vec<u8>) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = request
            .body(body.map(Body::from).unwrap_or_else(Body::empty))
            .expect("the history grammar builds only valid requests");
        let router = match way {
            Way::Socket => &self.socket,
            Way::Network => &self.network,
        };

        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();

        (status, bytes.to_vec())
    }

    /// Sends one request, and gives its answer: the status and the fields `error` and `message`
    /// of its body. For a pairing with no code, it gives the clients that the request added too.
    async fn send(&self, call: &Call) -> (Value, Option<Value>) {
        let method = Method::from_bytes(call.method.as_bytes()).unwrap();
        let body = match &call.payload {
            Payload::Empty => None,
            Payload::PairHere { name, access } => {
                Some(json!({"name": name, "access": access}).to_string())
            }
            Payload::PairCode(code) => {
                let code = match code {
                    Code::Text(text) => text.clone(),
                    Code::TokenOfAClient => self.full.clone(),
                    Code::WrongRest(rest) => format!("{}{rest}", self.waiting),
                };
                Some(json!({ "code": code }).to_string())
            }
        };
        let before = self.clients().await;

        let token = self.token(call.sent);
        let (status, bytes) = self
            .exchange(method, &call.path, token, call.way, body)
            .await;
        let body: Value = orckales_core::serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let answer =
            json!({"status": status.as_u16(), "error": body["error"], "message": body["message"]});

        let added = match call.payload {
            Payload::PairHere { .. } | Payload::PairCode(_) => {
                let after = self.clients().await;
                let added: Vec<_> = after
                    .into_iter()
                    .filter(|client| !before.contains(client))
                    .map(|client| json!([client.name, client.access.to_string()]))
                    .collect();
                Some(json!(added))
            }
            Payload::Empty => None,
        };

        (answer, added)
    }

    async fn clients(&self) -> Vec<Client> {
        self.host.clients().list(NOW).await.unwrap()
    }
}

/// One segment of a path: empty, plain, lowercase hex, letters outside ASCII, or percent-encoded
/// bytes of any text.
fn segment() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        "[a-zA-Z0-9._~-]{1,12}",
        "[0-9a-f]{2,32}",
        "[à-ÿ例え]{1,3}",
        any::<String>()
            .prop_filter("a segment holds one byte at least", |text| !text.is_empty())
            .prop_map(|text| { text.bytes().map(|byte| format!("%{byte:02X}")).collect() }),
    ]
}

/// How a path is bent after it is built.
fn bend() -> impl Strategy<Value = Option<(u8, usize, String)>> {
    prop_oneof![
        3 => Just(None),
        1 => (0u8..6, 0usize..6, segment()).prop_map(Some),
    ]
}

fn bent(path: String, bend: Option<(u8, usize, String)>) -> String {
    let Some((kind, at, segment)) = bend else {
        return path;
    };
    let mut parts: Vec<String> = path.split('/').map(str::to_owned).collect();
    let at = 1 + at % (parts.len() - 1).max(1);

    match kind {
        0 => return format!("{path}/"),
        1 => parts.insert(at.min(parts.len()), String::new()),
        2 if parts.len() > 2 => {
            parts.remove(at.min(parts.len() - 1));
        }
        3 => parts.push(segment),
        4 => {
            let at = at.min(parts.len() - 1);
            parts[at] = parts[at].to_uppercase();
        }
        _ => return format!("{path}?site={segment}"),
    }

    parts.join("/")
}

/// A path: a template of the table with generated segments, or a free sequence of the words of
/// the API, then bent or not.
fn path() -> impl Strategy<Value = String> {
    let from_table = (0..TABLE.len(), segment(), segment())
        .prop_map(|(row, site, id)| TABLE[row].1.replace("{site}", &site).replace("{id}", &id));
    let free = prop::collection::vec(prop::sample::select(&WORDS[..]), 0..6)
        .prop_map(|words| format!("/{}", words.join("/")));

    (prop_oneof![4 => from_table, 1 => free], bend()).prop_map(|(path, bend)| bent(path, bend))
}

/// The name of a pairing: a name that a client may have four times in five, else an empty name,
/// a name of more than 64 characters, or a name with a control character.
fn pairing_name() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => "\\PC{1,64}",
        1 => prop_oneof![
            Just(String::new()),
            "\\PC{65,80}",
            ("\\PC{0,30}", "\\p{Cc}", "\\PC{0,30}").prop_map(|(head, control, tail)| format!("{head}{control}{tail}")),
        ],
    ]
}

/// A pairing code that no waiting client holds.
fn code() -> impl Strategy<Value = Code> {
    prop_oneof![
        "\\PC{0,60}".prop_map(Code::Text),
        "[0-9a-f]{48}".prop_map(Code::Text),
        Just(Code::TokenOfAClient),
        "[0-9a-f]{32}".prop_map(Code::WrongRest),
    ]
}

fn call() -> impl Strategy<Value = Call> {
    let way = prop_oneof![Just(Way::Socket), Just(Way::Network)];
    let sent = prop::sample::select(&EVERY_SENT[..]);
    let request = (
        prop::sample::select(&METHODS[..]),
        path(),
        sent.clone(),
        way.clone(),
    )
        .prop_map(|(method, path, sent, way)| Call {
            method,
            path,
            sent,
            way,
            payload: Payload::Empty,
        });
    let here = (pairing_name(), prop::sample::select(&["full", "sign"][..]))
        .prop_map(|(name, access)| Payload::PairHere { name, access });
    let pairing = (
        prop_oneof![here, code().prop_map(Payload::PairCode)],
        sent,
        way,
    )
        .prop_map(|(payload, sent, way)| Call {
            method: "POST",
            path: "/v1/pair".to_owned(),
            sent,
            way,
            payload,
        });

    prop_oneof![5 => request, 2 => pairing]
}

/// The first segment of the base that is not empty, so a constructed history takes its values
/// from the base.
fn value_of(base: &[Call], fallback: &str) -> String {
    base.iter()
        .flat_map(|call| {
            segments(&call.path)
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .rev()
        .find(|segment| !segment.is_empty() && !WORDS.contains(&segment.as_str()))
        .unwrap_or_else(|| fallback.to_owned())
}

fn request(method: &'static str, path: String, sent: Sent) -> Call {
    Call {
        method,
        path,
        sent,
        way: Way::Network,
        payload: Payload::Empty,
    }
}

/// The base, then every row of the table with every bearer.
fn every_row(base: &[Call]) -> Vec<Call> {
    let (site, id) = (value_of(base, "example.com"), "00ff".to_owned());
    let mut calls = base.to_vec();
    for (method, template, _) in TABLE {
        let path = template.replace("{site}", &site).replace("{id}", &id);
        calls.extend(EVERY_SENT.map(|sent| request(method, path.clone(), sent)));
    }

    calls
}

/// The base, then the entry routes with an empty id and with an empty site, for the bearers
/// that the rows name and for one that they do not.
fn empty_segments(base: &[Call]) -> Vec<Call> {
    let site = value_of(base, "example.com");
    let mut calls = base.to_vec();
    for (method, template, _) in TABLE
        .iter()
        .filter(|(_, template, _)| template.contains("{id}"))
    {
        for path in [
            template.replace("{site}", &site).replace("{id}", ""),
            template.replace("{site}", "").replace("{id}", "00ff"),
        ] {
            calls.extend(
                [Sent::Full, Sent::Read, Sent::Write, Sent::Sign]
                    .map(|sent| request(method, path.clone(), sent)),
            );
        }
    }

    calls
}

/// The base, then `HEAD` of every `GET` row, for every bearer.
fn head_of_get_rows(base: &[Call]) -> Vec<Call> {
    let site = value_of(base, "example.com");
    let mut calls = base.to_vec();
    for (_, template, _) in TABLE.iter().filter(|(method, _, _)| *method == "GET") {
        let path = template.replace("{site}", &site).replace("{id}", "00ff");
        calls.extend(EVERY_SENT.map(|sent| request("HEAD", path.clone(), sent)));
    }

    calls
}

/// The base, then a pairing with no code over the network and over the socket.
fn pairing_both_ways(base: &[Call]) -> Vec<Call> {
    // A name of a client has 64 characters at most.
    let name: String = value_of(base, "agent").chars().take(64).collect();
    let refused_names = [
        String::new(),
        "x".repeat(65),
        format!("{name}\n"),
        format!("\u{7}{name}"),
    ];
    let here = |name: &str, access| Payload::PairHere {
        name: name.to_owned(),
        access,
    };

    let mut payloads = vec![here(&name, "full"), here(&name, "sign")];
    payloads.extend(refused_names.iter().map(|name| here(name, "full")));
    payloads.extend([
        Payload::PairCode(Code::Text(name.clone())),
        Payload::PairCode(Code::Text(String::new())),
        Payload::PairCode(Code::TokenOfAClient),
        Payload::PairCode(Code::WrongRest("0".repeat(32))),
    ]);

    let mut calls = base.to_vec();
    for way in [Way::Network, Way::Socket] {
        calls.extend(payloads.iter().map(|payload| Call {
            method: "POST",
            path: "/v1/pair".to_owned(),
            sent: Sent::Nothing,
            way,
            payload: payload.clone(),
        }));
    }

    calls
}

/// A copy of the clean trace with the answer of the first request that `pick` names set to
/// `answer`.
fn with_answer(
    trace: &Trace,
    calls: &[Call],
    pick: impl Fn(&Call) -> bool,
    answer: Value,
) -> Option<Trace> {
    let index = calls.iter().position(pick)?;
    let mut observations = trace.observations().to_vec();
    let slot = observations
        .iter_mut()
        .filter(|observation| observation.checkpoint == "answer")
        .nth(index)?;
    slot.value = answer;

    Some(Trace::new(observations))
}

oracle_property!(
    route_access,
    Property {
        id: "route-access",
        law: Law {
            statement: "Access by the table: for every request that a row of the route table takes and every bearer, the answer is 401 with unauthorized exactly when the row does not name the bearer, and a bearer that the row names reaches the route: no 401, no 405, and not the 404 of a missing route. No route, owner only: for every request that no row takes, a full client gets 404 not_found when no row has the path and 405 method_not_allowed when a row has it with another method, and every other bearer gets 401 unauthorized. A row takes a request when the method is its method and each segment is its segment, or any segment that is not empty for {site} or {id}; a path with an empty segment is no route, and HEAD is no route. Pairing: for every POST /v1/pair with a name and an access and no code, over the network it gets 403 wrong_code; over the socket, a name of 1 to 64 characters with no control character gets 200 and pairs one client with that name and access, and any other name gets 400 invalid_name; a code that no waiting client holds gets 403 wrong_code either way; only a 200 pairs a client. No panic: the router answers every request.",
            authority: "docs/reference/api.md, the sections \"Tokens\", \"Routes\", and \"Errors\"; lat.md/server.md, \"The route table\"; lat.md/adr/0008-the-bridge-has-a-token-of-its-own.md; lat.md/clients.md, \"Pairing\". Decision by Charlike Mike Reagent (GitHub tunnckoCore), 2026-12-20: every bearer but a full client gets 401 for a request that no route takes, a path with an empty segment is no route, HEAD is no route, and the law of pairing covers a code that no waiting client holds and a name that the server refuses.",
            limits: "It says nothing about the answer of a route past the check. Bodies are empty or the JSON of a pairing, and no history sends a code that a client once held, used or ended. The vault has no PIN and the server no prompt. The storage is the memory of the process, which never fails. The route POST /v1/init of a Worker is outside it.",
        },
        owns: &[
            "src/api.rs#routes",
            "src/api.rs#Route",
            "src/api.rs#Needs",
            "src/api.rs#TokenCheck",
            "src/api.rs#fits",
            "src/api.rs#router",
            "src/api.rs#require_token",
            "src/api.rs#pair",
            "src/server.rs#Server::bearer",
        ],
        oracle: RouteAccess,
        histories: Histories::generated(prop::collection::vec(call(), 1..10))
            .runs(40)
            .fixed_seeds(&[1, 2])
            .state(REFUSED_BY_ITS_ROW)
            .state(LET_IN_BY_ITS_ROW)
            .state(NO_ROUTE_FOR_THE_OWNER)
            .state(NO_ROUTE_FOR_ANOTHER_BEARER)
            .state(AN_EMPTY_SEGMENT)
            .state(HEAD_OF_A_GET_ROW)
            .state(PAIRING_OVER_THE_SOCKET)
            .state(PAIRING_OVER_THE_NETWORK)
            .state(A_REFUSED_NAME)
            .state(A_CODE_NO_CLIENT_HOLDS)
            .constructed("every row with every bearer", &[REFUSED_BY_ITS_ROW, LET_IN_BY_ITS_ROW], |base| every_row(base))
            .constructed(
                "the empty id and the empty site",
                &[AN_EMPTY_SEGMENT, NO_ROUTE_FOR_THE_OWNER, NO_ROUTE_FOR_ANOTHER_BEARER],
                |base| empty_segments(base),
            )
            .constructed(
                "HEAD of every GET row",
                &[HEAD_OF_A_GET_ROW, NO_ROUTE_FOR_THE_OWNER, NO_ROUTE_FOR_ANOTHER_BEARER],
                |base| head_of_get_rows(base),
            )
            .constructed(
                "each kind of pairing both ways",
                &[
                    PAIRING_OVER_THE_SOCKET,
                    PAIRING_OVER_THE_NETWORK,
                    A_REFUSED_NAME,
                    A_CODE_NO_CLIENT_HOLDS,
                ],
                |base| pairing_both_ways(base),
            ),
        work: None,
    }
    .calibrate_trace(
        "a sign client reads an entry",
        ACCESS_BY_THE_TABLE,
        HistoryRef::Constructed("every row with every bearer"),
        |trace, calls| {
            let pick = |call: &Call| call.sent == Sent::Sign && call.method == "GET" && call.path.starts_with("/v1/entries/");
            with_answer(trace, calls, pick, json!({"status": 200, "error": null, "message": null}))
        },
    )
    .calibrate_trace(
        "a read service key is refused a read",
        ACCESS_BY_THE_TABLE,
        HistoryRef::Constructed("every row with every bearer"),
        |trace, calls| {
            let pick = |call: &Call| call.sent == Sent::Read && call.method == "GET" && call.path == "/v1/entries";
            let refusal = json!({"status": 401, "error": "unauthorized", "message": "the request has no token that is good for it"});
            with_answer(trace, calls, pick, refusal)
        },
    )
    .with_difference("did not reach its route")
    .calibrate_trace(
        "the empty id tells a service key that no route is there",
        NO_ROUTE_OWNER_ONLY,
        HistoryRef::Constructed("the empty id and the empty site"),
        |trace, calls| {
            let pick = |call: &Call| call.sent == Sent::Read && call.method == "GET" && call.path.ends_with('/');
            with_answer(trace, calls, pick, json!({"status": 404, "error": "not_found", "message": "no such route"}))
        },
    )
    .calibrate_trace(
        "the empty site reaches the entry route",
        NO_ROUTE_OWNER_ONLY,
        HistoryRef::Constructed("the empty id and the empty site"),
        |trace, calls| {
            let pick = |call: &Call| call.sent == Sent::Full && call.path.contains("/entries//");
            with_answer(trace, calls, pick, json!({"status": 404, "error": "not_found", "message": "the vault holds no such entry"}))
        },
    )
    .calibrate_trace(
        "HEAD answers the owner as GET",
        NO_ROUTE_OWNER_ONLY,
        HistoryRef::Constructed("HEAD of every GET row"),
        |trace, calls| {
            let pick = |call: &Call| call.sent == Sent::Full && call.path == "/v1/status";
            with_answer(trace, calls, pick, json!({"status": 200, "error": null, "message": null}))
        },
    )
    .calibrate_trace(
        "a pairing with no code over the network pairs a client",
        PAIRING,
        HistoryRef::Constructed("each kind of pairing both ways"),
        |trace, calls| {
            let pick = |call: &Call| {
                call.way == Way::Network && matches!(call.payload, Payload::PairHere { .. })
            };
            with_answer(trace, calls, pick, json!({"status": 200, "error": null, "message": null}))
        },
    )
    .calibrate_trace(
        "a refused name gets the answer of a server that failed",
        PAIRING,
        HistoryRef::Constructed("each kind of pairing both ways"),
        |trace, calls| {
            let pick = |call: &Call| {
                let Payload::PairHere { name, .. } = &call.payload else {
                    return false;
                };
                call.way == Way::Socket && !is_client_name(name)
            };
            let internal = json!({"status": 500, "error": "internal", "message": "the server cannot pair the client"});
            with_answer(trace, calls, pick, internal)
        },
    )
    .calibrate_trace(
        "a code that no waiting client holds gets the answer of a server that failed",
        PAIRING,
        HistoryRef::Constructed("each kind of pairing both ways"),
        |trace, calls| {
            let pick = |call: &Call| matches!(call.payload, Payload::PairCode(Code::WrongRest(_)));
            let internal = json!({"status": 500, "error": "internal", "message": "the server cannot pair the client"});
            with_answer(trace, calls, pick, internal)
        },
    )
    .calibrate_trace(
        "the router panics",
        NO_PANIC,
        HistoryRef::Constructed("every row with every bearer"),
        |trace, _| {
            let mut observations = trace.observations().to_vec();
            observations.push(Observation {
                checkpoint: "panic".to_owned(),
                value: json!("a handler panicked"),
            });
            Some(Trace::new(observations))
        },
    )
);
