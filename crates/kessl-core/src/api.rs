//! The HTTP API of kessl as both sides see it: the body of each request, the body of each answer,
//! the body of an error answer, and the pairing URL.
//!
//! The server, the Worker, the CLI, and the client connection take these types, so a field that
//! one side renames fails to compile on the other. The module builds for `wasm32-unknown-unknown`.
//! The route table, which gives each route its access, stays in the server.

// @lat: [[overview#The contract of the HTTP API]]

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use crate::vault::{Access, Entry, Secret, ServiceKey};

/// The body of `POST /v1/unlock`. A request with no body unlocks a vault with no PIN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unlock {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
}

/// The body of `POST /v1/pair`: a pairing code, or, over the socket of the vault only, the name
/// and the access of a client that pairs itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Pair {
    Code { code: String },
    Here { name: String, access: ClientAccess },
}

/// The body of `POST /v1/clients`, which makes a pairing code for a new client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewClient {
    pub name: String,
    pub access: ClientAccess,
}

/// The body of `POST /v1/entries`. A client that passes on a secret that it did not read sends
/// it as JSON, and the server reads it as a [`Secret`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewEntry<S = Secret> {
    pub site: String,
    pub name: String,
    pub secret: S,
}

/// The body of `PUT /v1/entries/{site}/{id}`: the new name and the new secret of the entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Replacement<S = Secret> {
    pub name: String,
    pub secret: S,
}

/// The body of `POST /v1/entries/{site}/{id}/derive`: the context and the bytes of the key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Derivation {
    pub context: String,
    pub length: usize,
}

/// The body of `POST /v1/service-keys`. A server whose host gives no prompt takes the PIN here,
/// and a server with a prompt refuses it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewServiceKey {
    pub name: String,
    pub access: Access,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
}

/// The answer of `GET /v1/status`. A server with an idle lock gives the time when it locks
/// itself, in seconds since the Unix epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locks_at: Option<u64>,
}

/// An entry as a list shows it: without its secret, and with the kind of the secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedEntry {
    pub id: String,
    pub site: String,
    pub name: String,
    pub kind: String,
    pub created: u64,
    pub updated: u64,
}

impl ListedEntry {
    pub fn of(entry: &Entry) -> Self {
        Self {
            id: entry.id.clone(),
            site: entry.site.clone(),
            name: entry.name.clone(),
            kind: kind_of(&entry.secret),
            created: entry.created,
            updated: entry.updated,
        }
    }
}

/// The kind of a secret, as the tag of its JSON gives it.
fn kind_of(secret: &Secret) -> String {
    #[derive(Deserialize)]
    struct Tagged {
        kind: String,
    }

    serde_json::to_value(secret)
        .and_then(serde_json::from_value::<Tagged>)
        .expect("the JSON of a secret has its kind")
        .kind
}

/// The answer of `GET /v1/entries/{site}/{id}`: the entry with its secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShownEntry {
    pub id: String,
    pub site: String,
    pub name: String,
    pub created: u64,
    pub updated: u64,
    pub secret: ShownSecret,
}

impl ShownEntry {
    pub fn of(entry: Entry) -> Self {
        let secret = match entry.secret {
            Secret::Passkey { .. } => ShownSecret::Passkey(OnlyKind::Passkey),
            secret => ShownSecret::Secret(secret),
        };

        Self {
            id: entry.id,
            site: entry.site,
            name: entry.name,
            created: entry.created,
            updated: entry.updated,
            secret,
        }
    }
}

/// The secret of an entry as the server shows it: every kind with all its fields, but a passkey
/// with its kind alone, because the server never gives a credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ShownSecret {
    Secret(Secret),
    Passkey(OnlyKind),
}

/// A kind with no other field: `{"kind": "passkey"}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OnlyKind {
    Passkey,
}

/// The answer of `POST /v1/entries/{site}/{id}/code`: the next code of a `totp` or `hotp` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextCode {
    pub code: String,
}

/// The answer of `POST /v1/entries/{site}/{id}/derive`: the derived key in hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedKey {
    pub key: String,
}

/// The answer of `POST /v1/generate`, whose body is a [`crate::vault::Recipe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Generated {
    pub value: String,
}

/// What a paired client may ask of the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAccess {
    /// Every request.
    Full,
    /// Only the requests of a security key and the state of the server, so the secret of no
    /// entry.
    Sign,
}

/// The access as JSON writes it: `full` or `sign`.
impl fmt::Display for ClientAccess {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Full => "full",
            Self::Sign => "sign",
        })
    }
}

/// A client as the server lists it: without its token and without its pairing code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Client {
    pub id: String,
    pub name: String,
    pub access: ClientAccess,
    /// When the client paired, in seconds since the Unix epoch. `None` while its pairing code
    /// waits for it.
    pub paired: Option<u64>,
    /// When its pairing code ends, in seconds since the Unix epoch. `None` for a paired client.
    pub expires: Option<u64>,
}

/// The answer of `POST /v1/clients`: a pairing code, and the client that it pairs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingCode {
    #[serde(flatten)]
    pub client: Client,
    pub code: String,
}

/// The answer of `POST /v1/pair`: the new client and its token, which the server does not keep.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Paired {
    #[serde(flatten)]
    pub client: Client,
    pub token: String,
}

/// The answer of `POST /v1/service-keys`: the new service key, and the key itself, which the
/// server shows in this one answer and never again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MadeServiceKey {
    #[serde(flatten)]
    pub service_key: ServiceKey,
    pub key: String,
}

/// The answer of `POST /v1/init` on Cloudflare Workers: the keys of the new vault, and the
/// pairing URL of its first client, once.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MadeVault {
    pub server_key: String,
    pub recovery_key: String,
    pub pairing_url: String,
}

/// The body of every error answer: `{"error": "<code>", "message": "<text>"}`.
///
/// A field that an answer does not have, or that is no text, is empty, because a proxy or another
/// server can answer with no such body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ErrorBody {
    /// The code of the error, which [`ErrorCode::as_str`] gives for a server of kessl.
    #[serde(deserialize_with = "text_or_empty")]
    pub error: String,
    #[serde(deserialize_with = "text_or_empty")]
    pub message: String,
}

/// The text of a JSON string, or an empty text for every other JSON value.
fn text_or_empty<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::String(text) => Ok(text),
        _ => Ok(String::new()),
    }
}

impl ErrorBody {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            error: code.as_str().to_owned(),
            message: message.into(),
        }
    }
}

/// The code of an error answer. Each code has one HTTP status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    BadRequest,
    InvalidId,
    WrongKind,
    InvalidSecret,
    InvalidLength,
    InvalidRecipe,
    PinNeeded,
    InvalidName,
    Unauthorized,
    WrongPin,
    NotConfirmed,
    WrongCode,
    NotFound,
    MethodNotAllowed,
    Exists,
    NameTaken,
    Changed,
    VaultExists,
    Locked,
    UnlockFailed,
    Internal,
    NoPasskeys,
    NotSetUp,
}

impl ErrorCode {
    /// The text of the code, in the field `error` of the body.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::InvalidId => "invalid_id",
            Self::WrongKind => "wrong_kind",
            Self::InvalidSecret => "invalid_secret",
            Self::InvalidLength => "invalid_length",
            Self::InvalidRecipe => "invalid_recipe",
            Self::PinNeeded => "pin_needed",
            Self::InvalidName => "invalid_name",
            Self::Unauthorized => "unauthorized",
            Self::WrongPin => "wrong_pin",
            Self::NotConfirmed => "not_confirmed",
            Self::WrongCode => "wrong_code",
            Self::NotFound => "not_found",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::Exists => "exists",
            Self::NameTaken => "name_taken",
            Self::Changed => "changed",
            Self::VaultExists => "vault_exists",
            Self::Locked => "locked",
            Self::UnlockFailed => "unlock_failed",
            Self::Internal => "internal",
            Self::NoPasskeys => "no_passkeys",
            Self::NotSetUp => "not_set_up",
        }
    }

    /// The HTTP status of an answer with this code.
    pub fn status(self) -> u16 {
        match self {
            Self::BadRequest
            | Self::InvalidId
            | Self::WrongKind
            | Self::InvalidSecret
            | Self::InvalidLength
            | Self::InvalidRecipe
            | Self::PinNeeded
            | Self::InvalidName => 400,
            Self::Unauthorized => 401,
            Self::WrongPin | Self::NotConfirmed | Self::WrongCode => 403,
            Self::NotFound => 404,
            Self::MethodNotAllowed => 405,
            Self::Exists | Self::NameTaken | Self::Changed | Self::VaultExists => 409,
            Self::Locked => 423,
            Self::UnlockFailed | Self::Internal => 500,
            Self::NoPasskeys => 501,
            Self::NotSetUp => 503,
        }
    }
}

// @lat: [[clients#Pairing]]
/// The pairing URL of a pairing code: the address of the server, then `/#` and the code. A
/// browser sends no fragment of a URL, so a pairing URL that someone opens there gives the code
/// to nobody.
pub fn pairing_url(address: &str, code: &str) -> String {
    format!("{}/#{code}", address.trim().trim_end_matches('/'))
}

/// The address of the server and the pairing code of a pairing URL, or `None` for a text that is
/// no pairing URL of an HTTP address.
pub fn split_pairing_url(url: &str) -> Option<(&str, &str)> {
    let (address, code) = url.trim().split_once('#')?;
    let address = address.trim_end_matches('/');

    let is_http = address.starts_with("http://") || address.starts_with("https://");
    if !is_http || code.is_empty() {
        return None;
    }

    Some((address, code))
}
