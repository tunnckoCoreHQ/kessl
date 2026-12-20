//! This oracle owns the error answers of the HTTP API: the code, the status, and the body that
//! `Server::router` gives a request that fails, checked on each answer. It owns the error type
//! `ApiError` and `read_json` in `src/api.rs`, the extractors of the path, the query, and the
//! body there, and the passkey errors of `src/passkey.rs`.
//!
//! ```text
//! GET  /v1/entries/example.com/00ff                     // 404 not_found
//! POST /v1/entries/s.com/<seed>/derive {"length": 8161}  // 400 invalid_length
//! POST /v1/entries {"secret": "hunter2", ...}            // 400 bad_request, and no "hunter2" in the message
//! POST /v1/entries {"secret": {"text": "t"}, ...}        // 400 bad_request, and the message names `kind`
//! GET  /v1/entries/%FF/00ff                              // 400 bad_request, as JSON
//! POST /v1/generate  (2 MiB and one byte)                // 413 too_large, as JSON
//! ```
//!
//! A body of 2 MiB and one byte fails before any handler of kessl runs, in the extractor of
//! axum. What does the client get? The same JSON as every other error, `{"error", "message"}`,
//! with `too_large` and `413`, and not the plain text of axum.
//!
//! Three parts decide each answer. The situation is what the request meets: a missing entry, a
//! body that its route cannot read, a locked server, and every other row of the error table.
//! The table gives each code one status. The body of an error is the JSON of two fields, the
//! code and a message, and a message keeps the values of the body out, because a body can hold
//! a secret or the PIN.
//!
//! - The documented code and status. For every request in a situation that the error table of
//!   `docs/reference/api.md` names, the answer has the code of that situation, and the status
//!   that the table gives the code ("Each error code gives its HTTP status", lat.md/overview.md).
//! - The error shape. For every answer with a status of 400 or more, the body is the JSON
//!   `{"error", "message"}`, with a code of the table and a text message ("An error is the JSON
//!   `{"error": "<code>", "message": "<text>"}`").
//! - No value of the body. For every request with a body that its route cannot read, the
//!   answer is `400 bad_request`, and the message holds no value of the body ("A message quotes
//!   no value of the body, because a body can hold a secret or the PIN").
//! - A missing field is named. For every body that lacks a field that its route needs, the
//!   message names the field, as the test `an_error_for_a_body_quotes_no_value_of_the_body`
//!   asks for `kind`. The body of a pairing is one of two shapes, so this law leaves it out.
//! - No panic. For every request, the router gives an answer and does not panic.
//!
//! Decision by Charlike Mike Reagent (GitHub tunnckoCore), 2026-12-20 and 2026-12-21: a body
//! over 2 MiB gets `413 too_large`, a path, a query string, or a body that the server cannot
//! read gets `400 bad_request`, as when the stream of a body fails, all as JSON, and the code
//! `changed` is gone, because no route answers it.
//!
//! The model reads the host and the situation, and nothing that the server gave. Each history
//! has one host: no PIN, a PIN and no prompt, a PIN and a prompt that refuses, or a key
//! protection that fails. Then it has situations that the host can meet, with generated sites,
//! ids, names, PINs, recipes, and bodies. A body that its route cannot read starts from a
//! valid body of the route and breaks one place of it: a required field removed, a value of
//! the wrong type, an unknown tag, the text cut short, or no JSON at all, with a marker text
//! and a marker number where the body is wrong. Constructed histories send every situation of
//! each host, a body at the limit and one byte over it, and a body whose stream fails. The
//! driver makes a new vault in the memory of the process for each history. It seals the server
//! key of a host with a PIN with a low work factor of `scrypt`, in the form that the server
//! reads, so a history opens it in a moment. It does what a situation needs first, such as
//! adding an entry, or locking or unlocking the server, and then sends the request whose answer
//! is judged. It records the status, the code, and whether the body is the JSON of the two
//! fields, and the message only for a body that its route cannot read, because other messages
//! hold the names of files that change with each vault. The check compares each answer under
//! its law.
//!
//! The Worker answers `POST /v1/init` with `vault_exists`, and a missing binding with
//! `not_set_up`, outside `Server::router`, so these laws leave both out. The storage is the
//! memory of the process: `internal` comes only from a file of the vault that is not valid.
//! `exists` comes only from a passkey that the vault holds already, so only a build with the
//! cargo feature `passkey` reaches it, and only a build without it reaches `no_passkeys`.

mod common;

use std::cell::Cell;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{Method, Request, header};
use common::{PIN, TestClock, TestHost};
use futures_util::TryStreamExt;
use kessl_core::vault::{ClientAccess, KeyPair, KeyProtection, Secret, Vault};
use kessl_server::{Answer, Prompt, Reason, Server, Via};
use object_store::ObjectStoreExt;
use orckales_core::proptest::prelude::*;
use orckales_core::serde_json::{Value, json};
use orckales_core::{
    Histories, HistoryRef, Law, Observation, Observer, Oracle, Property, Trace, Verdict, caught,
    differs, oracle_property, violation,
};
use tower::ServiceExt;

const CODE_AND_STATUS: &str = "the documented code and status";
const SHAPE: &str = "the error shape";
const NO_VALUE: &str = "no value of the body";
const FIELD_NAMED: &str = "a missing field is named";
const NO_PANIC: &str = "no panic";

const A_BODY_THAT_CANNOT_BE_READ: &str = "a body that its route cannot read";
const A_MISSING_FIELD: &str = "a missing field";
const A_BODY_AT_THE_LIMIT: &str = "a body at the limit";
const A_BODY_OVER_THE_LIMIT: &str = "a body over the limit";
const A_PATH_THAT_IS_NOT_UTF8: &str = "a path that is not UTF-8";
const A_LOCKED_SERVER: &str = "a locked server";
const A_HOST_WITH_A_PIN: &str = "a host with a PIN";
const A_PROMPT_THAT_REFUSES: &str = "a prompt that refuses";
const A_KEY_PROTECTION_THAT_FAILS: &str = "a key protection that fails";

/// The longest body that the server reads: 2 MiB (docs/reference/api.md, "Errors").
const LIMIT: usize = 2 * 1024 * 1024;

/// The error table of `docs/reference/api.md`, "Errors": each code and its status.
const TABLE: &[(&str, u16)] = &[
    ("bad_request", 400),
    ("invalid_id", 400),
    ("wrong_kind", 400),
    ("invalid_secret", 400),
    ("invalid_length", 400),
    ("invalid_recipe", 400),
    ("pin_needed", 400),
    ("invalid_name", 400),
    ("unauthorized", 401),
    ("wrong_pin", 403),
    ("not_confirmed", 403),
    ("wrong_code", 403),
    ("not_found", 404),
    ("method_not_allowed", 405),
    ("exists", 409),
    ("name_taken", 409),
    ("vault_exists", 409),
    ("too_large", 413),
    ("locked", 423),
    ("unlock_failed", 500),
    ("internal", 500),
    ("no_passkeys", 501),
    ("not_set_up", 503),
];

fn status_of(code: &str) -> Option<u16> {
    TABLE
        .iter()
        .find(|(name, _)| *name == code)
        .map(|(_, status)| *status)
}

/// The machine that a history runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Host {
    /// A vault with no PIN, unlocked.
    NoPin,
    /// A vault with a PIN and a host with no prompt, unlocked with the PIN.
    PinNoPrompt,
    /// A vault with a PIN and a host whose prompt gives no PIN, unlocked with the PIN.
    PinPromptRefuses,
    /// A key protection that never gives the server key, so the server stays locked.
    KeyProtectionFails,
}

/// A route of one entry, with a body that the route takes when it has one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryRoute {
    Get,
    Put,
    Delete,
    Code,
    Derive,
}

/// The kind of a secret that a situation stores first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Note,
    ApiKey,
    Password,
    Totp,
    Hotp,
    Seed,
}

/// What breaks one place of a valid body.
#[derive(Clone, Debug)]
enum Break {
    /// A required field is removed: the leaf at this index of the body's fields.
    Remove(usize),
    /// The value of the field at this index takes a value of another type.
    WrongType(usize, u8),
    /// The text of the body is cut after this many bytes.
    Cut(usize),
    /// The body is the marker text alone.
    NotJson,
}

#[derive(Clone, Debug)]
enum Situation {
    MissingEntry {
        site: String,
        id: String,
        route: EntryRoute,
    },
    IdNotHex {
        site: String,
        id: String,
        route: EntryRoute,
    },
    WrongKind {
        kind: Kind,
        derive: bool,
    },
    UnusableOtp {
        secret: Value,
    },
    DeriveTooLong {
        length: u64,
    },
    BadRecipe {
        recipe: Value,
    },
    BadClientName {
        name: String,
    },
    WrongCode {
        code: String,
        network: bool,
    },
    PairHereOverNetwork {
        name: String,
    },
    MissingClient {
        id: String,
    },
    MissingServiceKey {
        id: String,
    },
    NameTaken {
        name: String,
    },
    EmptySite,
    Unreadable {
        route: usize,
        body: Value,
        fields: Vec<Field>,
        broken: Break,
        marker: u32,
    },
    Locked {
        route: EntryRoute,
    },
    UnlockWithoutPin,
    UnlockWithWrongPin {
        pin: String,
    },
    ServiceKeyWithoutPin,
    ServiceKeyWithWrongPin {
        pin: String,
    },
    ServiceKeyRefused,
    ServiceKeyWithPinInRequest,
    UnlockFails,
    BrokenFile,
    Passkey,
    PathNotUtf8 {
        route: usize,
        at_id: bool,
        bytes: Vec<u8>,
    },
    RepeatedQuery {
        first: String,
        second: String,
    },
    BodySize {
        size: usize,
    },
    /// A body whose stream fails after this many bytes, as when the client goes away.
    BodyFails {
        after: usize,
    },
}

#[derive(Clone, Debug)]
struct History {
    host: Host,
    situations: Vec<Situation>,
}

/// A field of a body: its path, the type of its value, and whether the route needs it.
#[derive(Clone, Debug)]
struct Field {
    path: Vec<&'static str>,
    ty: Ty,
    required: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ty {
    Text,
    Number,
    /// A text from a fixed list, such as the kind of a secret.
    Tag,
    /// A list of tags, such as the sets of characters.
    Tags,
    Object,
}

/// What the model owes one situation.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Owed {
    /// An error answer with this code, the status of the table, and the shape of an error. For
    /// a body that its route cannot read, the message holds neither marker, and it names the
    /// missing field when there is one.
    Error {
        code: &'static str,
        marker: Option<u32>,
        field: Option<&'static str>,
    },
    /// An answer below 400.
    NoError,
}

/// The marker text and the marker number of a body. Neither is a word of a message.
fn marker_text(marker: u32) -> String {
    format!("hunter{marker}zq!")
}

fn marker_number(marker: u32) -> u64 {
    7_000_000_000 + u64::from(marker)
}

/// The routes that read a body, by index: the method, the path, and whether a pairing body,
/// whose missing field no message names.
const BODY_ROUTES: [(&str, &str, bool); 8] = [
    ("POST", "/v1/entries", false),
    ("PUT", "/v1/entries/example.com/00ff", false),
    ("POST", "/v1/entries/example.com/00ff/derive", false),
    ("POST", "/v1/generate", false),
    ("POST", "/v1/pair", true),
    ("POST", "/v1/clients", false),
    ("POST", "/v1/service-keys", false),
    ("POST", "/v1/unlock", false),
];

/// The routes whose path has a segment of the request, by index: the method and the path with
/// `{site}` and `{id}`.
const PATH_ROUTES: [(&str, &str); 7] = [
    ("GET", "/v1/entries/{site}/{id}"),
    ("PUT", "/v1/entries/{site}/{id}"),
    ("DELETE", "/v1/entries/{site}/{id}"),
    ("POST", "/v1/entries/{site}/{id}/code"),
    ("POST", "/v1/entries/{site}/{id}/derive"),
    ("DELETE", "/v1/clients/{id}"),
    ("DELETE", "/v1/service-keys/{id}"),
];

fn owed(situation: &Situation) -> Owed {
    let error = |code| Owed::Error {
        code,
        marker: None,
        field: None,
    };

    match situation {
        Situation::MissingEntry { .. } => error("not_found"),
        Situation::IdNotHex { .. } => error("invalid_id"),
        Situation::WrongKind { .. } => error("wrong_kind"),
        Situation::UnusableOtp { .. } => error("invalid_secret"),
        Situation::DeriveTooLong { .. } => error("invalid_length"),
        Situation::BadRecipe { .. } => error("invalid_recipe"),
        Situation::BadClientName { .. } => error("invalid_name"),
        Situation::WrongCode { .. } | Situation::PairHereOverNetwork { .. } => error("wrong_code"),
        Situation::MissingClient { .. } | Situation::MissingServiceKey { .. } => error("not_found"),
        Situation::NameTaken { .. } => error("name_taken"),
        Situation::EmptySite | Situation::ServiceKeyWithPinInRequest => error("bad_request"),
        Situation::Unreadable {
            route,
            fields,
            broken,
            marker,
            ..
        } => {
            let field = match broken {
                Break::Remove(index) if !BODY_ROUTES[*route].2 => {
                    fields[*index].path.last().copied()
                }
                _ => None,
            };
            Owed::Error {
                code: "bad_request",
                marker: Some(*marker),
                field,
            }
        }
        Situation::Locked { .. } => error("locked"),
        Situation::UnlockWithoutPin | Situation::ServiceKeyWithoutPin => error("pin_needed"),
        Situation::UnlockWithWrongPin { .. } | Situation::ServiceKeyWithWrongPin { .. } => {
            error("wrong_pin")
        }
        Situation::ServiceKeyRefused => error("not_confirmed"),
        Situation::UnlockFails => error("unlock_failed"),
        Situation::BrokenFile => error("internal"),
        Situation::Passkey if cfg!(feature = "passkey") => error("exists"),
        Situation::Passkey => error("no_passkeys"),
        Situation::PathNotUtf8 { .. } | Situation::RepeatedQuery { .. } => error("bad_request"),
        Situation::BodySize { size } if *size > LIMIT => error("too_large"),
        Situation::BodyFails { .. } => error("bad_request"),
        Situation::BodySize { .. } => Owed::NoError,
    }
}

struct ErrorAnswers;

impl Oracle for ErrorAnswers {
    type History = History;
    type Expected = Vec<Owed>;

    fn model(&self, history: &History, _trace: &Trace) -> Vec<Owed> {
        history.situations.iter().map(owed).collect()
    }

    fn driver(&self, history: &History, observe: &mut Observer) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime on this thread");
        let machine = runtime.block_on(Machine::new(history.host));

        for situation in &history.situations {
            match caught(|| runtime.block_on(machine.meet(situation))) {
                Ok(answer) => observe.observe("answer", answer),
                Err(panic) => {
                    observe.observe("panic", panic);
                    return;
                }
            }
        }
    }

    fn check(&self, history: &History, trace: &Trace, expected: &Vec<Owed>) -> Verdict {
        let mut verdict = differs("panic", NO_PANIC, trace.first("panic"), None::<&str>);
        let answers = trace.at("answer");

        for (index, (situation, owed)) in history.situations.iter().zip(expected).enumerate() {
            let Some(answer) = answers.get(index).copied() else {
                return verdict
                    .and(|| violation("answer", CODE_AND_STATUS, "a situation got no answer"));
            };
            verdict = verdict.and(|| check_answer(situation, owed, answer));
        }

        verdict
    }

    fn reached(&self, history: &History, _trace: &Trace, _expected: &Vec<Owed>) -> Vec<String> {
        let mut states = Vec::new();
        match history.host {
            Host::NoPin => {}
            Host::PinNoPrompt => states.push(A_HOST_WITH_A_PIN),
            Host::PinPromptRefuses => states.extend([A_HOST_WITH_A_PIN, A_PROMPT_THAT_REFUSES]),
            Host::KeyProtectionFails => states.push(A_KEY_PROTECTION_THAT_FAILS),
        }
        for situation in &history.situations {
            match situation {
                Situation::Unreadable {
                    broken: Break::Remove(_),
                    ..
                } => {
                    states.extend([A_BODY_THAT_CANNOT_BE_READ, A_MISSING_FIELD]);
                }
                Situation::Unreadable { .. } => states.push(A_BODY_THAT_CANNOT_BE_READ),
                Situation::BodySize { size } if *size > LIMIT => states.push(A_BODY_OVER_THE_LIMIT),
                Situation::BodySize { size } if *size == LIMIT => states.push(A_BODY_AT_THE_LIMIT),
                Situation::PathNotUtf8 { .. } => states.push(A_PATH_THAT_IS_NOT_UTF8),
                Situation::Locked { .. } => states.push(A_LOCKED_SERVER),
                _ => {}
            }
        }
        states.sort_unstable();
        states.dedup();

        states.into_iter().map(str::to_owned).collect()
    }
}

/// Compares one answer with what the model owes it. The shape comes first, because an answer
/// that is no error body has no code to compare.
fn check_answer(situation: &Situation, owed: &Owed, answer: &Value) -> Verdict {
    let Owed::Error {
        code,
        marker,
        field,
    } = owed
    else {
        return match answer["status"].as_u64() {
            Some(status) if status < 400 => Verdict::Pass,
            _ => violation(
                "answer",
                CODE_AND_STATUS,
                &format!("an answer below 400 is owed: {answer}"),
            ),
        };
    };

    let owed_status = status_of(code).expect("every owed code is in the table");
    differs("shape", SHAPE, &answer["shape"], json!(true))
        .and(|| {
            let observed = json!({"error": answer["error"], "status": answer["status"]});
            differs(
                "answer",
                CODE_AND_STATUS,
                observed,
                json!({"error": code, "status": owed_status}),
            )
        })
        .and(|| match marker {
            Some(marker) => {
                let message = answer["message"].as_str().unwrap_or_default();
                let quotes = message.contains(&marker_text(*marker))
                    || message.contains(&marker_number(*marker).to_string());
                match quotes {
                    true => violation(
                        "message",
                        NO_VALUE,
                        &format!("{situation:?} got the message {message:?}"),
                    ),
                    false => Verdict::Pass,
                }
            }
            None => Verdict::Pass,
        })
        .and(|| match field {
            Some(field) => {
                let message = answer["message"].as_str().unwrap_or_default();
                match message.contains(field) {
                    true => Verdict::Pass,
                    false => violation(
                        "message",
                        FIELD_NAMED,
                        &format!("the message {message:?} does not name `{field}`"),
                    ),
                }
            }
            None => Verdict::Pass,
        })
}

/// The state of the server that a situation needs before its request.
enum Needs {
    Unlocked,
    Locked,
    Either,
}

/// A situation with an entry, a client, or a service key needs an unlocked server, and a
/// situation of the lock or the unlock needs a locked one. The others need neither.
fn needs(situation: &Situation) -> Needs {
    match situation {
        Situation::Locked { .. }
        | Situation::UnlockWithoutPin
        | Situation::UnlockWithWrongPin { .. }
        | Situation::UnlockFails => Needs::Locked,
        Situation::BadRecipe { .. }
        | Situation::WrongCode { .. }
        | Situation::PairHereOverNetwork { .. }
        | Situation::PathNotUtf8 { .. }
        | Situation::RepeatedQuery { .. }
        | Situation::BodySize { .. }
        | Situation::BodyFails { .. } => Needs::Either,
        Situation::Unreadable { route, .. } if [3, 4, 6, 7].contains(route) => Needs::Either,
        _ => Needs::Unlocked,
    }
}

/// The server key sealed with the PIN, in the form that `seal_server_key` gives the key
/// protection: an `age` file of the `scrypt` recipient. The work factor is low, so a history
/// opens it in a moment, and no law reads it.
fn pin_file(server_key: &KeyPair) -> Vec<u8> {
    let mut recipient =
        age::scrypt::Recipient::new(age::secrecy::SecretString::from(PIN.to_owned()));
    recipient.set_work_factor(2);

    age::encrypt(&recipient, server_key.to_text().as_bytes()).unwrap()
}

/// A prompt that shows and gives no PIN, as a user who cancels.
struct Refuses;

impl Prompt for Refuses {
    fn ask<'a>(
        &'a self,
        _: Reason<'a>,
        _: bool,
    ) -> Pin<Box<dyn Future<Output = Answer> + Send + 'a>> {
        Box::pin(async { Answer::Nothing })
    }
}

/// A key protection that never gives the server key.
struct Fails;

impl KeyProtection for Fails {
    fn seal(&self, _: &[u8]) -> io::Result<Vec<u8>> {
        Err(io::Error::other("this machine seals nothing"))
    }

    fn unseal(&self, _: &[u8]) -> io::Result<Vec<u8>> {
        Err(io::Error::other("this machine unseals nothing"))
    }
}

/// A new vault of a host, its server, and the client token of a `full` client.
struct Machine {
    host: Host,
    test_host: TestHost,
    socket: Router,
    network: Router,
    token: String,
    /// Whether the server holds the server key now. A situation that needs the other state
    /// locks or unlocks it first.
    unlocked: Cell<bool>,
}

/// One recorded answer: the status, the code, whether the body is the JSON of an error, and the
/// message when a law reads it.
fn answer_of(status: u16, bytes: &[u8], keep_message: bool) -> Value {
    let body: Value = orckales_core::serde_json::from_slice(bytes).unwrap_or(Value::Null);
    let shape = body.as_object().is_some_and(|fields| {
        fields.len() == 2
            && fields.get("error").is_some_and(Value::is_string)
            && fields.get("message").is_some_and(Value::is_string)
    });
    let message = if keep_message {
        body["message"].clone()
    } else {
        Value::Null
    };

    json!({"status": status, "error": body["error"], "shape": shape, "message": message})
}

/// The text of a segment of a path: every byte but an ASCII letter or digit percent-encoded, as
/// the CLI writes it.
fn encoded(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| match byte.is_ascii_alphanumeric() {
            true => char::from(*byte).to_string(),
            false => format!("%{byte:02X}"),
        })
        .collect()
}

fn entry_request(route: EntryRoute, site: &str, id: &str) -> (Method, String, Option<String>) {
    let path = format!(
        "/v1/entries/{}/{}",
        encoded(site.as_bytes()),
        encoded(id.as_bytes())
    );
    let replacement = json!({"name": "n", "secret": {"kind": "note", "text": "t"}}).to_string();
    match route {
        EntryRoute::Get => (Method::GET, path, None),
        EntryRoute::Put => (Method::PUT, path, Some(replacement)),
        EntryRoute::Delete => (Method::DELETE, path, None),
        EntryRoute::Code => (Method::POST, format!("{path}/code"), None),
        EntryRoute::Derive => (
            Method::POST,
            format!("{path}/derive"),
            Some(json!({"context": "c", "length": 32}).to_string()),
        ),
    }
}

fn secret_of(kind: Kind) -> Value {
    match kind {
        Kind::Note => json!({"kind": "note", "text": "t"}),
        Kind::ApiKey => json!({"kind": "api_key", "key": "k"}),
        Kind::Password => json!({"kind": "password", "password": "p"}),
        Kind::Totp => {
            json!({"kind": "totp", "key": "JBSWY3DPEHPK3PXP", "digits": 6, "period": 30, "algorithm": "sha1"})
        }
        Kind::Hotp => {
            json!({"kind": "hotp", "key": "JBSWY3DPEHPK3PXP", "digits": 6, "counter": 0, "algorithm": "sha1"})
        }
        Kind::Seed => {
            json!({"kind": "seed", "seed": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
        }
    }
}

impl Machine {
    async fn new(host: Host) -> Self {
        let storage = kessl_core::vault::storage_from_url("memory:///", []).unwrap();
        let server_key = KeyPair::generate();
        Vault::<Secret>::create(storage.clone(), &server_key, &KeyPair::generate())
            .await
            .unwrap();
        let sealed_server_key = match host {
            Host::PinNoPrompt | Host::PinPromptRefuses => pin_file(&server_key),
            Host::NoPin | Host::KeyProtectionFails => server_key.to_text().as_bytes().to_vec(),
        };
        let test_host = TestHost {
            storage,
            clock: Arc::new(TestClock::default()),
            sealed_server_key,
            recovery_key: String::new(),
        };
        let token = test_host.pair(ClientAccess::Full).await;
        let server = match host {
            Host::NoPin | Host::PinNoPrompt => test_host.server(None, None),
            Host::PinPromptRefuses => test_host.server(Some(Arc::new(Refuses)), None),
            Host::KeyProtectionFails => Server::new(
                test_host.storage.clone(),
                Arc::new(Fails),
                test_host.clock.clone(),
                None,
                test_host.sealed_server_key.clone(),
                None,
            ),
        };

        Self {
            host,
            socket: server.router(Via::Socket),
            network: server.router(Via::Network),
            test_host,
            token,
            unlocked: Cell::new(false),
        }
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        network: bool,
    ) -> (u16, Vec<u8>) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token))
            .body(body.map(Body::from).unwrap_or_else(Body::empty))
            .expect("the history grammar builds only valid requests");
        let router = if network { &self.network } else { &self.socket };

        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();

        (status, bytes.to_vec())
    }

    async fn json(&self, method: Method, path: &str, body: Option<Value>) -> (u16, Value) {
        let (status, bytes) = self
            .send(
                method,
                path,
                body.map(|body| body.to_string().into_bytes()),
                false,
            )
            .await;

        (
            status,
            orckales_core::serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// Adds an entry as the `full` client, and gives its path.
    async fn add(&self, site: &str, secret: Value) -> String {
        let (status, entry) = self
            .json(
                Method::POST,
                "/v1/entries",
                Some(json!({"site": site, "name": "n", "secret": secret})),
            )
            .await;
        assert_eq!(status, 201, "a situation stores its entry first: {entry}");

        format!(
            "/v1/entries/{}/{}",
            encoded(site.as_bytes()),
            entry["id"].as_str().unwrap()
        )
    }

    /// The PIN that unlocks this host, as the body of `POST /v1/unlock`.
    fn unlock_body(&self) -> Option<Value> {
        match self.host {
            Host::PinNoPrompt | Host::PinPromptRefuses => Some(json!({ "pin": PIN })),
            Host::NoPin | Host::KeyProtectionFails => None,
        }
    }

    /// Locks the server when it holds the server key.
    async fn locked(&self) {
        if self.unlocked.replace(false) {
            let (status, _) = self.json(Method::POST, "/v1/lock", None).await;
            assert_eq!(status, 204);
        }
    }

    /// Unlocks the server, with the PIN of a host that has one, when it is locked.
    async fn unlocked(&self) {
        if !self.unlocked.replace(true) {
            let (status, body) = self
                .json(Method::POST, "/v1/unlock", self.unlock_body())
                .await;
            assert_eq!(
                status, 204,
                "the situation unlocks the server first: {body}"
            );
        }
    }

    /// Does what a situation needs first, sends the request whose answer is judged, and gives
    /// that answer.
    async fn meet(&self, situation: &Situation) -> Value {
        let judged = |(status, bytes): (u16, Vec<u8>)| answer_of(status, &bytes, false);
        let text = |value: Value| Some(value.to_string().into_bytes());
        match needs(situation) {
            Needs::Unlocked => self.unlocked().await,
            Needs::Locked => self.locked().await,
            Needs::Either => {}
        }

        match situation {
            Situation::MissingEntry { site, id, route }
            | Situation::IdNotHex { site, id, route } => {
                let (method, path, body) = entry_request(*route, site, id);
                judged(
                    self.send(method, &path, body.map(String::into_bytes), false)
                        .await,
                )
            }
            Situation::WrongKind { kind, derive } => {
                let path = self.add("kind.example", secret_of(*kind)).await;
                match derive {
                    true => judged(
                        self.send(
                            Method::POST,
                            &format!("{path}/derive"),
                            text(json!({"context": "c", "length": 32})),
                            false,
                        )
                        .await,
                    ),
                    false => judged(
                        self.send(Method::POST, &format!("{path}/code"), None, false)
                            .await,
                    ),
                }
            }
            Situation::UnusableOtp { secret } => {
                // The secret cannot be used, so the first request that fails is judged: the
                // one that stores it, or the one that asks for its code.
                let body = json!({"site": "otp.example", "name": "n", "secret": secret});
                let (status, bytes) = self
                    .send(Method::POST, "/v1/entries", text(body), false)
                    .await;
                if status >= 400 {
                    return judged((status, bytes));
                }
                let entry: Value = orckales_core::serde_json::from_slice(&bytes).unwrap();
                let path = format!(
                    "/v1/entries/otp.example/{}/code",
                    entry["id"].as_str().unwrap()
                );
                judged(self.send(Method::POST, &path, None, false).await)
            }
            Situation::DeriveTooLong { length } => {
                let path = self.add("seed.example", secret_of(Kind::Seed)).await;
                let body = text(json!({"context": "c", "length": length}));
                judged(
                    self.send(Method::POST, &format!("{path}/derive"), body, false)
                        .await,
                )
            }
            Situation::BadRecipe { recipe } => judged(
                self.send(Method::POST, "/v1/generate", text(recipe.clone()), false)
                    .await,
            ),
            Situation::BadClientName { name } => {
                let body = text(json!({"name": name, "access": "full"}));
                judged(self.send(Method::POST, "/v1/clients", body, false).await)
            }
            Situation::WrongCode { code, network } => judged(
                self.send(
                    Method::POST,
                    "/v1/pair",
                    text(json!({ "code": code })),
                    *network,
                )
                .await,
            ),
            Situation::PairHereOverNetwork { name } => {
                let body = text(json!({"name": name, "access": "sign"}));
                judged(self.send(Method::POST, "/v1/pair", body, true).await)
            }
            Situation::MissingClient { id } => judged(
                self.send(
                    Method::DELETE,
                    &format!("/v1/clients/{}", encoded(id.as_bytes())),
                    None,
                    false,
                )
                .await,
            ),
            Situation::MissingServiceKey { id } => {
                let path = format!("/v1/service-keys/{}", encoded(id.as_bytes()));
                judged(self.send(Method::DELETE, &path, None, false).await)
            }
            Situation::NameTaken { name } => {
                let mut body = json!({"name": name, "access": "read"});
                if self.host == Host::PinNoPrompt {
                    body["pin"] = json!(PIN);
                }
                let (status, made) = self
                    .json(Method::POST, "/v1/service-keys", Some(body.clone()))
                    .await;
                assert_eq!(
                    status, 201,
                    "the first service key of the name is made: {made}"
                );
                judged(
                    self.send(Method::POST, "/v1/service-keys", text(body), false)
                        .await,
                )
            }
            Situation::EmptySite => {
                let body = text(json!({"site": "", "name": "n", "secret": secret_of(Kind::Note)}));
                judged(self.send(Method::POST, "/v1/entries", body, false).await)
            }
            Situation::Unreadable {
                route,
                body,
                fields,
                broken,
                marker,
            } => {
                let (method, path, _) = BODY_ROUTES[*route];
                let bytes = broken_body(body, fields, broken, *marker);
                let (status, answer) = self
                    .send(
                        Method::from_bytes(method.as_bytes()).unwrap(),
                        path,
                        Some(bytes),
                        false,
                    )
                    .await;
                answer_of(status, &answer, true)
            }
            Situation::Locked { route } => {
                let (method, path, body) = entry_request(*route, "locked.example", "00ff");
                judged(
                    self.send(method, &path, body.map(String::into_bytes), false)
                        .await,
                )
            }
            Situation::UnlockWithoutPin => {
                judged(self.send(Method::POST, "/v1/unlock", None, false).await)
            }
            Situation::UnlockWithWrongPin { pin } => judged(
                self.send(
                    Method::POST,
                    "/v1/unlock",
                    text(json!({ "pin": pin })),
                    false,
                )
                .await,
            ),
            Situation::ServiceKeyWithoutPin | Situation::ServiceKeyRefused => {
                let body = text(json!({"name": "agent", "access": "read"}));
                judged(
                    self.send(Method::POST, "/v1/service-keys", body, false)
                        .await,
                )
            }
            Situation::ServiceKeyWithWrongPin { pin } => {
                let body = text(json!({"name": "agent", "access": "read", "pin": pin}));
                judged(
                    self.send(Method::POST, "/v1/service-keys", body, false)
                        .await,
                )
            }
            Situation::ServiceKeyWithPinInRequest => {
                let body = text(json!({"name": "agent", "access": "read", "pin": PIN}));
                judged(
                    self.send(Method::POST, "/v1/service-keys", body, false)
                        .await,
                )
            }
            Situation::UnlockFails => {
                judged(self.send(Method::POST, "/v1/unlock", None, false).await)
            }
            Situation::BrokenFile => {
                let before = self.files().await;
                let path = self.add("broken.example", secret_of(Kind::Note)).await;
                let after = self.files().await;
                let file = after
                    .into_iter()
                    .find(|file| !before.contains(file))
                    .expect("the entry has a new file");
                let location = object_store::path::Path::from(file);
                self.test_host
                    .storage
                    .put(&location, b"no age file".to_vec().into())
                    .await
                    .unwrap();
                judged(self.send(Method::GET, &path, None, false).await)
            }
            Situation::Passkey => judged(self.passkey().await),
            Situation::PathNotUtf8 {
                route,
                at_id,
                bytes,
            } => {
                let (method, template) = PATH_ROUTES[*route];
                let segment = encoded(bytes);
                let path = match *at_id || !template.contains("{site}") {
                    true => template
                        .replace("{site}", "example.com")
                        .replace("{id}", &segment),
                    false => template.replace("{site}", &segment).replace("{id}", "00ff"),
                };
                judged(
                    self.send(
                        Method::from_bytes(method.as_bytes()).unwrap(),
                        &path,
                        None,
                        false,
                    )
                    .await,
                )
            }
            Situation::RepeatedQuery { first, second } => {
                let path = format!(
                    "/v1/entries?site={}&site={}",
                    encoded(first.as_bytes()),
                    encoded(second.as_bytes())
                );
                judged(self.send(Method::GET, &path, None, false).await)
            }
            Situation::BodyFails { after } => {
                let start = Bytes::from(br#"{"recipe":"uuid"}"#.repeat(*after / 17 + 1));
                let chunks: [Result<Bytes, io::Error>; 2] =
                    [Ok(start), Err(io::Error::other("the client went away"))];
                let request = Request::builder()
                    .method(Method::POST)
                    .uri("/v1/generate")
                    .header(header::AUTHORIZATION, format!("Bearer {}", self.token))
                    .body(Body::from_stream(futures_util::stream::iter(chunks)))
                    .unwrap();
                let response = self.socket.clone().oneshot(request).await.unwrap();
                let status = response.status().as_u16();
                let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap();
                judged((status, bytes.to_vec()))
            }
            Situation::BodySize { size } => {
                let mut body = br#"{"recipe":"uuid"}"#.to_vec();
                body.resize(*size, b' ');
                judged(
                    self.send(Method::POST, "/v1/generate", Some(body), false)
                        .await,
                )
            }
        }
    }

    /// The files of the entries of the vault.
    async fn files(&self) -> Vec<String> {
        let prefix = object_store::path::Path::from("vault");
        let files: Vec<_> = self
            .test_host
            .storage
            .list(Some(&prefix))
            .try_collect()
            .await
            .unwrap();

        files
            .into_iter()
            .map(|file| file.location.to_string())
            .collect()
    }

    /// Sends a passkey of the vault as a new entry. A build without the feature `passkey` sends a
    /// credential that it cannot read. A build with it makes a passkey through the security key
    /// first, so the vault holds the credential already.
    #[cfg(not(feature = "passkey"))]
    async fn passkey(&self) -> (u16, Vec<u8>) {
        let body = json!({"site": "example.com", "name": "n", "secret": {"kind": "passkey", "credential": "AAAA"}});
        self.send(
            Method::POST,
            "/v1/entries",
            Some(body.to_string().into_bytes()),
            false,
        )
        .await
    }

    #[cfg(feature = "passkey")]
    async fn passkey(&self) -> (u16, Vec<u8>) {
        use soft_fido2_ctap::cbor::{self, Value as Cbor};

        let text = |value: &str| Cbor::Text(value.to_owned());
        let parameters = Cbor::Map(vec![
            (Cbor::Integer(1), Cbor::Bytes(vec![0x11; 32])),
            (
                Cbor::Integer(2),
                Cbor::Map(vec![
                    (text("id"), text("example.com")),
                    (text("name"), text("Example")),
                ]),
            ),
            (
                Cbor::Integer(3),
                Cbor::Map(vec![
                    (text("id"), Cbor::Bytes(b"user-1".to_vec())),
                    (text("name"), text("alice")),
                ]),
            ),
            (
                Cbor::Integer(4),
                Cbor::Array(vec![Cbor::Map(vec![
                    (text("alg"), Cbor::Integer(-7)),
                    (text("type"), text("public-key")),
                ])]),
            ),
            (
                Cbor::Integer(7),
                Cbor::Map(vec![
                    (text("rk"), Cbor::Bool(true)),
                    (text("uv"), Cbor::Bool(true)),
                ]),
            ),
        ]);
        let mut message = vec![0x01];
        message.extend(cbor::encode(&parameters).unwrap());
        let (status, answer) = self
            .send(Method::POST, "/v1/ctap", Some(message), false)
            .await;
        assert_eq!(
            (status, answer.first().copied()),
            (200, Some(0x00)),
            "the security key makes a passkey"
        );

        let server_key = std::str::from_utf8(&self.test_host.sealed_server_key).unwrap();
        let server_key = KeyPair::from_text(server_key).unwrap();
        let vault: Vault = Vault::open(self.test_host.storage.clone(), &server_key)
            .await
            .unwrap();
        let stored = vault.list("example.com").await.unwrap().remove(0);
        let body = json!({"site": "example.com", "name": "n", "secret": stored.secret});

        self.send(
            Method::POST,
            "/v1/entries",
            Some(body.to_string().into_bytes()),
            false,
        )
        .await
    }
}

/// The text of a valid body with one place broken, with the marker where the body is wrong.
fn broken_body(body: &Value, fields: &[Field], broken: &Break, marker: u32) -> Vec<u8> {
    let mut body = body.clone();
    match broken {
        Break::Remove(index) => {
            let (parent, last) = fields[*index].path.split_at(fields[*index].path.len() - 1);
            let object = parent.iter().fold(&mut body, |value, key| &mut value[*key]);
            object.as_object_mut().unwrap().remove(last[0]);
        }
        Break::WrongType(index, choice) => {
            let field = &fields[*index];
            let wrong = wrong_value(field.ty, *choice, marker);
            let slot = field
                .path
                .iter()
                .fold(&mut body, |value, key| &mut value[*key]);
            *slot = wrong;
        }
        Break::Cut(at) => {
            let text = body.to_string();
            let cut = 1 + at % (text.len() - 1);
            return text.as_bytes()[..cut].to_vec();
        }
        Break::NotJson => return marker_text(marker).into_bytes(),
    }

    body.to_string().into_bytes()
}

/// A value that a field of this type does not take, with a marker in it.
fn wrong_value(ty: Ty, choice: u8, marker: u32) -> Value {
    let (text, number) = (marker_text(marker), marker_number(marker));
    let choices = match ty {
        Ty::Text => vec![
            json!(number),
            json!(true),
            json!([text]),
            json!({ "x": text }),
        ],
        Ty::Number => vec![
            json!(text),
            json!(true),
            json!([number]),
            json!(-1 - i64::from(marker as i32).abs()),
        ],
        Ty::Tag => vec![json!(text), json!(number), json!([text])],
        Ty::Tags => vec![json!(text), json!([text]), json!(number)],
        Ty::Object => vec![json!(text), json!(number), json!([text])],
    };

    choices[usize::from(choice) % choices.len()].clone()
}

// Grammar.

fn site() -> impl Strategy<Value = String> {
    "\\PC{1,12}"
}

fn entry_route() -> impl Strategy<Value = EntryRoute> {
    prop::sample::select(
        &[
            EntryRoute::Get,
            EntryRoute::Put,
            EntryRoute::Delete,
            EntryRoute::Code,
            EntryRoute::Derive,
        ][..],
    )
}

/// An id that is not lowercase hex: hex around one character that is not.
fn id_not_hex() -> impl Strategy<Value = String> {
    ("[0-9a-f]{0,8}", "[g-zA-Z!~._é例-]", "[0-9a-f]{0,8}")
        .prop_map(|(head, odd, tail)| format!("{head}{odd}{tail}"))
}

/// A kind and a use that it does not take: a code of a kind that is no `totp` or `hotp`, or a
/// derived key of a kind that is no `seed`.
fn wrong_kind() -> impl Strategy<Value = Situation> {
    let no_code = prop::sample::select(&[Kind::Note, Kind::ApiKey, Kind::Password, Kind::Seed][..]);
    let no_derive = prop::sample::select(
        &[
            Kind::Note,
            Kind::ApiKey,
            Kind::Password,
            Kind::Totp,
            Kind::Hotp,
        ][..],
    );

    prop_oneof![
        no_code.prop_map(|kind| Situation::WrongKind {
            kind,
            derive: false
        }),
        no_derive.prop_map(|kind| Situation::WrongKind { kind, derive: true }),
    ]
}

/// A `totp` or `hotp` secret that cannot give a code: its digits are not 6 to 8, the period of a
/// `totp` is zero, or its key is not base32 or holds no byte (docs/reference/kinds.md).
fn unusable_otp() -> impl Strategy<Value = Value> {
    let good_key = || Just("JBSWY3DPEHPK3PXP".to_owned());
    let digits = || prop_oneof![0u8..6, 9u8..=255];
    let bad_key = || prop_oneof!["[A-Z2-7]{0,8}[01890!@]", "[ =]{0,4}"];
    let totp = prop_oneof![
        (digits(), Just(30u64), good_key()),
        (Just(6u8), Just(0u64), good_key()),
        (Just(6u8), Just(30u64), bad_key()),
    ]
    .prop_map(|(digits, period, key)| json!({"kind": "totp", "key": key, "digits": digits, "period": period, "algorithm": "sha256"}));
    let hotp = prop_oneof![(digits(), good_key()), (Just(6u8), bad_key())]
        .prop_map(|(digits, key)| json!({"kind": "hotp", "key": key, "digits": digits, "counter": 0, "algorithm": "sha1"}));

    prop_oneof![totp, hotp]
}

/// A recipe that the generator cannot make (docs/reference/kinds.md, "Recipes").
fn bad_recipe() -> impl Strategy<Value = Value> {
    let sets =
        prop::sample::subsequence(&["lowercase", "uppercase", "digits", "symbols"][..], 1..=4);
    prop_oneof![
        (0usize..2000).prop_map(|length| json!({"recipe": "characters", "length": length, "sets": []})),
        sets.clone().prop_flat_map(|sets| {
            let short = 0..sets.len();
            (Just(sets), prop_oneof![short, 1025usize..5000])
        }).prop_map(|(sets, length)| json!({"recipe": "characters", "length": length, "sets": sets})),
        prop_oneof![Just(0usize), 1025usize..5000].prop_map(|length| json!({"recipe": "pronounceable", "length": length})),
        (prop_oneof![Just(0usize), 1025usize..5000], "\\PC{0,3}").prop_map(|(words, separator)| json!({"recipe": "phrase", "words": words, "separator": separator})),
        (0usize..60).prop_map(|index| (0..64).filter(|words| ![12, 15, 18, 21, 24].contains(words)).nth(index).unwrap()).prop_map(|words| json!({"recipe": "bip39", "words": words})),
        ("[a-z?]{0,6}", "[^luds a?]|").prop_map(|(head, odd)| json!({"recipe": "mask", "mask": format!("{}?{odd}", head.replace('?', "??"))})),
        (1025usize..3000).prop_map(|places| json!({"recipe": "mask", "mask": "?d".repeat(places)})),
    ]
}

/// A client name that the server refuses: empty, of more than 64 characters, or with a control
/// character (docs/reference/api.md, `invalid_name`).
fn bad_client_name() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        "\\PC{65,80}",
        ("\\PC{0,20}", "\\p{Cc}", "\\PC{0,20}")
            .prop_map(|(head, control, tail)| format!("{head}{control}{tail}")),
    ]
}

fn client_name() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9 ._-]{1,30}"
}

/// A PIN that is not the PIN of the vault.
fn wrong_pin() -> impl Strategy<Value = String> {
    "[0-9a-z]{4,10}".prop_map(|pin| if pin == PIN { format!("{pin}0") } else { pin })
}

/// Bytes that are not UTF-8: text around a byte that starts no character of UTF-8, or a lead
/// byte with too few bytes after it.
fn not_utf8() -> impl Strategy<Value = Vec<u8>> {
    let odd = prop_oneof![
        (0x80u8..=0xBF).prop_map(|byte| vec![byte]),
        prop::sample::select(&[0xC0u8, 0xC1, 0xF5, 0xF8, 0xFE, 0xFF][..])
            .prop_map(|byte| vec![byte]),
        Just(vec![0xE2, 0x82]),
        Just(vec![0xED, 0xA0, 0x80]),
    ];

    ("[a-z0-9]{0,6}", odd, "[a-z0-9]{0,6}")
        .prop_map(|(head, odd, tail)| [head.into_bytes(), odd, tail.into_bytes()].concat())
}

fn field(path: &[&'static str], ty: Ty, required: bool) -> Field {
    Field {
        path: path.to_vec(),
        ty,
        required,
    }
}

/// The fields of a secret under the field `secret` of a body, with the field `kind` first.
fn in_secret(fields: Vec<Field>) -> Vec<Field> {
    let mut all = vec![
        field(&["secret"], Ty::Object, true),
        field(&["secret", "kind"], Ty::Tag, true),
    ];
    all.extend(fields.into_iter().map(|inner| Field {
        path: [&["secret"][..], &inner.path].concat(),
        ..inner
    }));

    all
}
/// A valid body of a route that reads one, and its fields.
fn readable_body(route: usize) -> BoxedStrategy<(Value, Vec<Field>)> {
    let secret = prop_oneof![
        Just((
            json!({"kind": "note", "text": "t"}),
            vec![field(&["text"], Ty::Text, true)]
        )),
        Just((
            json!({"kind": "api_key", "key": "k"}),
            vec![field(&["key"], Ty::Text, true)]
        )),
        Just((
            json!({"kind": "password", "username": "u", "password": "p"}),
            vec![
                field(&["username"], Ty::Text, false),
                field(&["password"], Ty::Text, true)
            ]
        )),
        Just((
            secret_of(Kind::Totp),
            vec![
                field(&["key"], Ty::Text, true),
                field(&["digits"], Ty::Number, true),
                field(&["period"], Ty::Number, true),
                field(&["algorithm"], Ty::Tag, true)
            ]
        )),
        Just((
            secret_of(Kind::Hotp),
            vec![
                field(&["key"], Ty::Text, true),
                field(&["digits"], Ty::Number, true),
                field(&["counter"], Ty::Number, true),
                field(&["algorithm"], Ty::Tag, true)
            ]
        )),
        Just((
            secret_of(Kind::Seed),
            vec![field(&["seed"], Ty::Text, true)]
        )),
    ];

    match route {
        0 => (site(), secret)
            .prop_map(move |(site, (secret, fields))| {
                let mut all = vec![
                    field(&["site"], Ty::Text, true),
                    field(&["name"], Ty::Text, true),
                ];
                all.extend(in_secret(fields));
                (json!({"site": site, "name": "n", "secret": secret}), all)
            })
            .boxed(),
        1 => secret
            .prop_map(move |(secret, fields)| {
                let mut all = vec![field(&["name"], Ty::Text, true)];
                all.extend(in_secret(fields));
                (json!({"name": "n", "secret": secret}), all)
            })
            .boxed(),
        2 => (1u32..64)
            .prop_map(move |length| {
                (
                    json!({"context": "c", "length": length}),
                    vec![
                        field(&["context"], Ty::Text, true),
                        field(&["length"], Ty::Number, true),
                    ],
                )
            })
            .boxed(),
        3 => prop_oneof![
            Just((
                json!({"recipe": "characters", "length": 12, "sets": ["digits"]}),
                vec![
                    field(&["length"], Ty::Number, true),
                    field(&["sets"], Ty::Tags, true)
                ]
            )),
            Just((
                json!({"recipe": "pronounceable", "length": 8}),
                vec![field(&["length"], Ty::Number, true)]
            )),
            Just((
                json!({"recipe": "mask", "mask": "?d?d"}),
                vec![field(&["mask"], Ty::Text, true)]
            )),
            Just((
                json!({"recipe": "phrase", "words": 3, "separator": "-"}),
                vec![
                    field(&["words"], Ty::Number, true),
                    field(&["separator"], Ty::Text, true)
                ]
            )),
            Just((
                json!({"recipe": "bip39", "words": 12}),
                vec![field(&["words"], Ty::Number, true)]
            )),
            Just((json!({"recipe": "uuid"}), vec![])),
        ]
        .prop_map(move |(recipe, fields)| {
            let mut all = vec![field(&["recipe"], Ty::Tag, true)];
            all.extend(fields);
            (recipe, all)
        })
        .boxed(),
        4 => prop_oneof![
            Just((
                json!({"code": "00"}),
                vec![field(&["code"], Ty::Text, true)]
            )),
            Just((
                json!({"name": "x", "access": "full"}),
                vec![
                    field(&["name"], Ty::Text, true),
                    field(&["access"], Ty::Tag, true)
                ]
            )),
        ]
        .boxed(),
        5 => Just((
            json!({"name": "x", "access": "sign"}),
            vec![
                field(&["name"], Ty::Text, true),
                field(&["access"], Ty::Tag, true),
            ],
        ))
        .boxed(),
        6 => Just((
            json!({"name": "x", "access": "read"}),
            vec![
                field(&["name"], Ty::Text, true),
                field(&["access"], Ty::Tag, true),
                field(&["pin"], Ty::Text, false),
            ],
        ))
        .boxed(),
        _ => Just((
            json!({"pin": "1234"}),
            vec![field(&["pin"], Ty::Text, false)],
        ))
        .boxed(),
    }
}

/// A body that its route cannot read: a valid body with one place broken. Only a required field
/// is removed, and a removed field of the pairing is no field of one shape alone.
fn unreadable(routes: &'static [usize]) -> impl Strategy<Value = Situation> {
    prop::sample::select(routes)
        .prop_flat_map(|route| (Just(route), readable_body(route)))
        .prop_flat_map(|(route, (body, fields))| {
            let required: Vec<usize> = (0..fields.len())
                .filter(|index| fields[*index].required)
                .collect();
            let mut breaks = vec![
                any::<usize>().prop_map(Break::Cut).boxed(),
                Just(Break::NotJson).boxed(),
            ];
            if !fields.is_empty() {
                breaks.push(
                    (0..fields.len(), any::<u8>())
                        .prop_map(|(index, choice)| Break::WrongType(index, choice))
                        .boxed(),
                );
            }
            if !required.is_empty() {
                breaks.push(
                    prop::sample::select(required)
                        .prop_map(Break::Remove)
                        .boxed(),
                );
            }
            let broken = prop::strategy::Union::new(breaks);
            (Just(route), Just(body), Just(fields), broken, any::<u32>())
        })
        .prop_map(
            |(route, body, fields, broken, marker)| Situation::Unreadable {
                route,
                body,
                fields,
                broken,
                marker,
            },
        )
}

/// The situations that a host can meet, with the legality of each in the grammar.
fn situation(host: Host) -> BoxedStrategy<Situation> {
    let hex_id = "[0-9a-f]{2,32}";
    let common = vec![
        (site(), hex_id, entry_route())
            .prop_map(|(site, id, route)| Situation::MissingEntry { site, id, route })
            .boxed(),
        (site(), id_not_hex(), entry_route())
            .prop_map(|(site, id, route)| Situation::IdNotHex { site, id, route })
            .boxed(),
        wrong_kind().boxed(),
        unusable_otp()
            .prop_map(|secret| Situation::UnusableOtp { secret })
            .boxed(),
        (8161u64..100_000)
            .prop_map(|length| Situation::DeriveTooLong { length })
            .boxed(),
        bad_recipe()
            .prop_map(|recipe| Situation::BadRecipe { recipe })
            .boxed(),
        bad_client_name()
            .prop_map(|name| Situation::BadClientName { name })
            .boxed(),
        ("\\PC{0,60}", any::<bool>())
            .prop_map(|(code, network)| Situation::WrongCode { code, network })
            .boxed(),
        client_name()
            .prop_map(|name| Situation::PairHereOverNetwork { name })
            .boxed(),
        "\\PC{1,20}"
            .prop_map(|id| Situation::MissingClient { id })
            .boxed(),
        "\\PC{1,20}"
            .prop_map(|id| Situation::MissingServiceKey { id })
            .boxed(),
        Just(Situation::EmptySite).boxed(),
        unreadable(&[0, 1, 2, 3, 4, 5, 6, 7]).boxed(),
        entry_route()
            .prop_map(|route| Situation::Locked { route })
            .boxed(),
        Just(Situation::BrokenFile).boxed(),
        (0..PATH_ROUTES.len(), any::<bool>(), not_utf8())
            .prop_map(|(route, at_id, bytes)| Situation::PathNotUtf8 {
                route,
                at_id,
                bytes,
            })
            .boxed(),
        ("\\PC{0,8}", "\\PC{0,8}")
            .prop_map(|(first, second)| Situation::RepeatedQuery { first, second })
            .boxed(),
        body_size()
            .prop_map(|size| Situation::BodySize { size })
            .boxed(),
        (0usize..64)
            .prop_map(|after| Situation::BodyFails { after })
            .boxed(),
    ];

    let mut all = match host {
        Host::KeyProtectionFails => vec![
            Just(Situation::UnlockFails).boxed(),
            entry_route()
                .prop_map(|route| Situation::Locked { route })
                .boxed(),
            bad_recipe()
                .prop_map(|recipe| Situation::BadRecipe { recipe })
                .boxed(),
            ("\\PC{0,60}", any::<bool>())
                .prop_map(|(code, network)| Situation::WrongCode { code, network })
                .boxed(),
            unreadable(&[3, 4, 6, 7]).boxed(),
            (0..PATH_ROUTES.len(), any::<bool>(), not_utf8())
                .prop_map(|(route, at_id, bytes)| Situation::PathNotUtf8 {
                    route,
                    at_id,
                    bytes,
                })
                .boxed(),
            body_size()
                .prop_map(|size| Situation::BodySize { size })
                .boxed(),
            (0usize..64)
                .prop_map(|after| Situation::BodyFails { after })
                .boxed(),
        ],
        _ => common,
    };
    match host {
        Host::NoPin => {
            all.push(
                client_name()
                    .prop_map(|name| Situation::NameTaken { name })
                    .boxed(),
            );
            all.push(Just(Situation::Passkey).boxed());
        }
        Host::PinNoPrompt => {
            all.push(
                client_name()
                    .prop_map(|name| Situation::NameTaken { name })
                    .boxed(),
            );
            all.push(Just(Situation::UnlockWithoutPin).boxed());
            all.push(
                wrong_pin()
                    .prop_map(|pin| Situation::UnlockWithWrongPin { pin })
                    .boxed(),
            );
            all.push(Just(Situation::ServiceKeyWithoutPin).boxed());
            all.push(
                wrong_pin()
                    .prop_map(|pin| Situation::ServiceKeyWithWrongPin { pin })
                    .boxed(),
            );
        }
        Host::PinPromptRefuses => {
            all.push(Just(Situation::ServiceKeyRefused).boxed());
            all.push(Just(Situation::ServiceKeyWithPinInRequest).boxed());
        }
        Host::KeyProtectionFails => {}
    }

    prop::strategy::Union::new(all).boxed()
}

/// The size of a body: at the limit, near it, or far over it.
fn body_size() -> impl Strategy<Value = usize> {
    prop_oneof![
        (LIMIT - 2..=LIMIT + 2),
        (LIMIT + 3..LIMIT + LIMIT / 2),
        (17usize..4096),
    ]
}

fn host() -> impl Strategy<Value = Host> {
    prop::sample::select(
        &[
            Host::NoPin,
            Host::PinNoPrompt,
            Host::PinPromptRefuses,
            Host::KeyProtectionFails,
        ][..],
    )
}

fn history() -> impl Strategy<Value = History> {
    host().prop_flat_map(|host| {
        prop::collection::vec(situation(host), 1..8)
            .prop_map(move |situations| History { host, situations })
    })
}

/// Every situation that a host can meet once, with values from the base.
fn every_situation(host: Host, base: &History) -> History {
    let marker = base.situations.len() as u32;
    let site = base
        .situations
        .iter()
        .find_map(|situation| match situation {
            Situation::MissingEntry { site, .. } | Situation::IdNotHex { site, .. } => {
                Some(site.clone())
            }
            _ => None,
        })
        .unwrap_or_else(|| "example.com".to_owned());
    let note = json!({"site": site, "name": "n", "secret": {"kind": "note", "text": "t"}});
    let note_fields = vec![
        Field {
            path: vec!["site"],
            ty: Ty::Text,
            required: true,
        },
        Field {
            path: vec!["name"],
            ty: Ty::Text,
            required: true,
        },
        Field {
            path: vec!["secret"],
            ty: Ty::Object,
            required: true,
        },
        Field {
            path: vec!["secret", "kind"],
            ty: Ty::Tag,
            required: true,
        },
        Field {
            path: vec!["secret", "text"],
            ty: Ty::Text,
            required: true,
        },
    ];
    let recipe = json!({"recipe": "phrase", "words": 3, "separator": "-"});
    let recipe_fields = vec![
        Field {
            path: vec!["recipe"],
            ty: Ty::Tag,
            required: true,
        },
        Field {
            path: vec!["words"],
            ty: Ty::Number,
            required: true,
        },
        Field {
            path: vec!["separator"],
            ty: Ty::Text,
            required: true,
        },
    ];
    let unreadable = |route, body: &Value, fields: &Vec<Field>, broken| Situation::Unreadable {
        route,
        body: body.clone(),
        fields: fields.clone(),
        broken,
        marker,
    };
    let generate_breaks = [
        unreadable(3, &recipe, &recipe_fields, Break::Remove(2)),
        unreadable(3, &recipe, &recipe_fields, Break::WrongType(1, 0)),
        unreadable(3, &recipe, &recipe_fields, Break::Cut(marker as usize)),
        unreadable(3, &recipe, &recipe_fields, Break::NotJson),
    ];
    let limits = [
        Situation::BodyFails { after: 0 },
        Situation::BodySize { size: LIMIT },
        Situation::BodySize { size: LIMIT + 1 },
    ];
    let not_utf8 = Situation::PathNotUtf8 {
        route: 0,
        at_id: false,
        bytes: vec![b'a', 0xFF],
    };

    let mut situations = match host {
        Host::KeyProtectionFails => vec![
            Situation::UnlockFails,
            Situation::Locked {
                route: EntryRoute::Get,
            },
            Situation::BadRecipe {
                recipe: json!({"recipe": "bip39", "words": 13}),
            },
        ],
        _ => vec![
            Situation::MissingEntry {
                site: site.clone(),
                id: "00ff".to_owned(),
                route: EntryRoute::Get,
            },
            Situation::IdNotHex {
                site: site.clone(),
                id: "00FF".to_owned(),
                route: EntryRoute::Delete,
            },
            Situation::WrongKind {
                kind: Kind::Note,
                derive: false,
            },
            Situation::WrongKind {
                kind: Kind::Totp,
                derive: true,
            },
            Situation::UnusableOtp {
                secret: json!({"kind": "totp", "key": "JBSWY3DPEHPK3PXP", "digits": 9, "period": 30, "algorithm": "sha1"}),
            },
            Situation::DeriveTooLong { length: 8161 },
            Situation::BadRecipe {
                recipe: json!({"recipe": "mask", "mask": "?d".repeat(1025)}),
            },
            Situation::BadClientName {
                name: String::new(),
            },
            Situation::WrongCode {
                code: site.clone(),
                network: false,
            },
            Situation::PairHereOverNetwork {
                name: "agent".to_owned(),
            },
            Situation::MissingClient {
                id: "0000000000000000".to_owned(),
            },
            Situation::MissingServiceKey { id: site.clone() },
            Situation::EmptySite,
            unreadable(0, &note, &note_fields, Break::Remove(4)),
            unreadable(0, &note, &note_fields, Break::Remove(3)),
            unreadable(0, &note, &note_fields, Break::WrongType(2, 0)),
            Situation::Locked {
                route: EntryRoute::Code,
            },
            Situation::BrokenFile,
            Situation::RepeatedQuery {
                first: site.clone(),
                second: "b".to_owned(),
            },
        ],
    };
    situations.extend(generate_breaks);
    situations.extend(limits);
    situations.push(not_utf8);
    match host {
        Host::NoPin => situations.extend([
            Situation::NameTaken {
                name: "agent".to_owned(),
            },
            Situation::Passkey,
        ]),
        Host::PinNoPrompt => situations.extend([
            Situation::NameTaken {
                name: "agent".to_owned(),
            },
            Situation::UnlockWithoutPin,
            Situation::UnlockWithWrongPin {
                pin: "0000".to_owned(),
            },
            Situation::ServiceKeyWithoutPin,
            Situation::ServiceKeyWithWrongPin {
                pin: "0000".to_owned(),
            },
        ]),
        Host::PinPromptRefuses => situations.extend([
            Situation::ServiceKeyRefused,
            Situation::ServiceKeyWithPinInRequest,
        ]),
        Host::KeyProtectionFails => {}
    }

    History { host, situations }
}

/// A copy of the clean trace with the answer of the first situation that `pick` names changed.
fn with_answer(
    trace: &Trace,
    history: &History,
    pick: impl Fn(&Situation) -> bool,
    change: impl Fn(&mut Value),
) -> Option<Trace> {
    let index = history.situations.iter().position(pick)?;
    let mut observations = trace.observations().to_vec();
    let slot = observations
        .iter_mut()
        .filter(|observation| observation.checkpoint == "answer")
        .nth(index)?;
    change(&mut slot.value);

    Some(Trace::new(observations))
}

fn histories() -> Histories<History> {
    Histories::generated(history())
        .runs(40)
        .fixed_seeds(&[1, 2])
        .state(A_BODY_THAT_CANNOT_BE_READ)
        .state(A_MISSING_FIELD)
        .state(A_BODY_AT_THE_LIMIT)
        .state(A_BODY_OVER_THE_LIMIT)
        .state(A_PATH_THAT_IS_NOT_UTF8)
        .state(A_LOCKED_SERVER)
        .state(A_HOST_WITH_A_PIN)
        .state(A_PROMPT_THAT_REFUSES)
        .state(A_KEY_PROTECTION_THAT_FAILS)
        .constructed(
            "every situation with no PIN",
            &[
                A_BODY_THAT_CANNOT_BE_READ,
                A_MISSING_FIELD,
                A_BODY_AT_THE_LIMIT,
                A_BODY_OVER_THE_LIMIT,
                A_PATH_THAT_IS_NOT_UTF8,
                A_LOCKED_SERVER,
            ],
            |base| every_situation(Host::NoPin, base),
        )
        .constructed(
            "every situation with a PIN and no prompt",
            &[A_HOST_WITH_A_PIN, A_LOCKED_SERVER],
            |base| every_situation(Host::PinNoPrompt, base),
        )
        .constructed(
            "every situation with a prompt that refuses",
            &[A_PROMPT_THAT_REFUSES, A_LOCKED_SERVER],
            |base| every_situation(Host::PinPromptRefuses, base),
        )
        .constructed(
            "every situation with a key protection that fails",
            &[A_KEY_PROTECTION_THAT_FAILS, A_LOCKED_SERVER],
            |base| every_situation(Host::KeyProtectionFails, base),
        )
}

oracle_property!(
    error_answers,
    Property {
        id: "error-answers",
        law: Law {
            statement: "The documented code and status: for every request in a situation that the error table names, the answer has the code of that situation and the status that the table gives the code. The error shape: for every answer with a status of 400 or more, the body is the JSON {\"error\", \"message\"}, with a code of the table and a text message. No value of the body: for every request with a body that its route cannot read, the answer is 400 bad_request, and the message holds no value of the body. A missing field is named: for every body that lacks a field that its route needs, the message names the field, but for the body of a pairing. No panic: the router answers every request.",
            authority: "docs/reference/api.md, \"Errors\"; lat.md/overview.md, \"The contract of the HTTP API\"; the test an_error_for_a_body_quotes_no_value_of_the_body of tests/api.rs. Decision by Charlike Mike Reagent (GitHub tunnckoCore), 2026-12-20: a body over 2 MiB gets 413 too_large, a path, a query string, or a body that the server cannot read gets 400 bad_request, as when the stream of a body fails, all as JSON, and the code changed is gone (2026-12-20 and 2026-12-21).",
            limits: "vault_exists and not_set_up are answers of the Worker, outside Server::router. The storage is memory, so internal comes only from a file of the vault that is not valid. exists comes only with the cargo feature passkey, and no_passkeys only without it. The bearer of every request is a full client.",
        },
        owns: &[
            "src/api.rs#ApiError",
            "src/api.rs#read_json",
            "src/api.rs#RequestBody",
            "src/api.rs#PathOf",
            "src/api.rs#QueryOf",
            "src/passkey.rs#invalid_passkey",
            "src/passkey.rs#no_passkeys",
        ],
        oracle: ErrorAnswers,
        histories: histories(),
        work: None,
    }
    .calibrate_trace(
        "a missing entry answers as the server failed",
        CODE_AND_STATUS,
        HistoryRef::Constructed("every situation with no PIN"),
        |trace, history| {
            with_answer(trace, history, |situation| matches!(situation, Situation::MissingEntry { .. }), |answer| {
                answer["status"] = json!(500);
                answer["error"] = json!("internal");
            })
        },
    )
    .calibrate_trace(
        "a taken name has the code with another status",
        CODE_AND_STATUS,
        HistoryRef::Constructed("every situation with no PIN"),
        |trace, history| {
            with_answer(trace, history, |situation| matches!(situation, Situation::NameTaken { .. }), |answer| {
                answer["status"] = json!(400);
            })
        },
    )
    .calibrate_trace(
        "a path that is not UTF-8 answers plain text",
        SHAPE,
        HistoryRef::Constructed("every situation with no PIN"),
        |trace, history| {
            with_answer(trace, history, |situation| matches!(situation, Situation::PathNotUtf8 { .. }), |answer| {
                answer["shape"] = json!(false);
                answer["error"] = Value::Null;
            })
        },
    )
    .calibrate_trace(
        "a body over the limit answers plain text",
        SHAPE,
        HistoryRef::Constructed("every situation with no PIN"),
        |trace, history| {
            with_answer(trace, history, |situation| matches!(situation, Situation::BodySize { size } if *size > LIMIT), |answer| {
                answer["shape"] = json!(false);
                answer["error"] = Value::Null;
            })
        },
    )
    .calibrate_trace(
        "a message quotes the marker of the body",
        NO_VALUE,
        HistoryRef::Constructed("every situation with no PIN"),
        |trace, history| {
            let marker = history.situations.iter().find_map(|situation| match situation {
                Situation::Unreadable { broken: Break::WrongType(..), marker, .. } => Some(*marker),
                _ => None,
            })?;
            with_answer(trace, history, |situation| matches!(situation, Situation::Unreadable { broken: Break::WrongType(..), .. }), |answer| {
                answer["message"] = json!(format!("invalid type: integer `{}`, expected a string", marker_number(marker)));
            })
        },
    )
    .with_difference("got the message")
    .calibrate_trace(
        "a missing field goes unnamed",
        FIELD_NAMED,
        HistoryRef::Constructed("every situation with no PIN"),
        |trace, history| {
            with_answer(trace, history, |situation| matches!(situation, Situation::Unreadable { broken: Break::Remove(_), .. }), |answer| {
                answer["message"] = json!("a value of the body is not what the route takes, at line 1 column 9");
            })
        },
    )
    .calibrate_trace(
        "the router panics",
        NO_PANIC,
        HistoryRef::Constructed("every situation with no PIN"),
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
