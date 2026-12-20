//! The connection of the CLI and of the bridge to their server: the address, the client token or
//! the service key, the pairing over the socket when there is no token, the agent, and the
//! answers of the HTTP API.

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use serde::Serialize;
use serde::de::{DeserializeOwned, IgnoredAny};
use serde_json::Value;
use ureq::{Agent, RequestBuilder};

use crate::api::ErrorBody;
use crate::client::{Address, Error, Pairing, pair_here, pairing_file};
use crate::settings::{Machine, Program, Setting, Source};
use crate::vault::ClientAccess;

const TOKEN_VARIABLE: &str = "KESSL_TOKEN";
const SERVICE_KEY_VARIABLE: &str = "KESSL_SERVICE_KEY";

// @lat: [[clients#The token of a client]]
/// The CLI or the bridge, before it has its token: the address of its server, and where its
/// token comes from.
pub struct Client {
    program: Program,
    address: Address,
    token: Token,
}

/// Where the token of a client comes from.
enum Token {
    /// A service key, a client token in a variable, or the client token of the pairing.
    Given(String),
    /// The file of a client token.
    File(String),
    /// Nothing: the client pairs over the socket, and keeps the pairing in this file.
    Pair(Result<PathBuf, Error>),
}

impl Client {
    /// The client of the program of `settings`, the CLI or the bridge: it reads the pairing of
    /// the program and picks the address of its server, and it reads no token file yet.
    ///
    /// The CLI takes the service key in `KESSL_SERVICE_KEY` first. Then it takes the file of
    /// `--client-token-file`, then the variable `KESSL_TOKEN`, then the file of the setting
    /// `client-token-file`. The bridge takes the file of the setting `bridge-token-file`. Each
    /// takes then the client token of its pairing, when that pairing is with this address. With
    /// none of them, the client pairs over the socket in [`Client::connect`].
    ///
    /// # Panics
    ///
    /// For the settings of the server, which is no client.
    pub fn new(settings: &Machine) -> Result<Self, Error> {
        let program = settings.program();
        let kept = Pairing::kept(settings)?;
        let address = Address::of(settings, kept.as_ref()).map_err(Error::NoAddress)?;

        let given = match program {
            Program::Client => given_to_the_cli(settings),
            Program::Bridge => file_of(settings, Setting::BridgeTokenFile).map(Token::File),
            Program::Server => panic!("the server is no client of a server"),
        };
        // The client token of a pairing goes only to the server of that pairing.
        let paired_here = kept.filter(|(pairing, _)| match (&pairing.server, &address) {
            (Some(server), Address::Url(url)) => server == url,
            (None, Address::Socket(_)) => true,
            _ => false,
        });
        let token = match (given, paired_here) {
            (Some(given), _) => given,
            (None, Some((pairing, _))) => Token::Given(pairing.token),
            (None, None) => Token::Pair(pairing_file(settings)),
        };

        Ok(Self {
            program,
            address,
            token,
        })
    }

    pub fn address(&self) -> &Address {
        &self.address
    }

    /// Reads the token, or pairs over the socket of the vault when the client has none and keeps
    /// the pairing: the CLI with the access `full`, and the bridge with `sign`. A client that
    /// reaches its server over the network pairs with a pairing URL. A request that takes longer
    /// than `timeout` counts as no answer.
    pub fn connect(self, timeout: Duration) -> Result<Connection, Error> {
        let (token, paired_now) = match self.token {
            Token::Given(token) => (token, false),
            Token::File(file) => (read_token(self.program, file)?, false),
            Token::Pair(file) => (
                pair_over_socket(self.program, &self.address, file, timeout)?,
                true,
            ),
        };

        Ok(Connection {
            agent: self.address.client_agent(timeout),
            address: self.address,
            token,
            paired_now,
        })
    }
}

/// The token of the CLI that a variable or a token file gives, in their order. The variables
/// come from the environment of the settings.
fn given_to_the_cli(settings: &Machine) -> Option<Token> {
    let variables = &settings.environment().variables;
    let service_key = variables
        .get(SERVICE_KEY_VARIABLE)
        .map(|key| key.trim().to_owned())
        .filter(|key| !key.is_empty());
    let in_variable = variables
        .get(TOKEN_VARIABLE)
        .filter(|token| !token.is_empty())
        .map(|token| token.trim().to_owned());
    let file = settings.get(Setting::ClientTokenFile).ok();
    let by_flag = matches!(&file, Some(file) if file.source == Source::Flag);

    match (service_key, by_flag, in_variable, file) {
        (Some(service_key), ..) => Some(Token::Given(service_key)),
        (None, true, _, file) => file.map(|file| Token::File(file.text)),
        (None, false, Some(token), _) => Some(Token::Given(token)),
        (None, false, None, file) => file.map(|file| Token::File(file.text)),
    }
}

/// The file that a token setting names. The setting has no default, so it has a value only when
/// a flag, a variable, or the config file gives one.
fn file_of(settings: &Machine, setting: Setting) -> Option<String> {
    settings.get(setting).ok().map(|file| file.text)
}

/// The token stays in its own file, and the client reads it for each run.
fn read_token(program: Program, file: String) -> Result<String, Error> {
    match fs::read_to_string(&file) {
        Ok(token) => Ok(token.trim().to_owned()),
        Err(error) => Err(Error::TokenFile {
            program,
            file,
            reason: error.to_string(),
        }),
    }
}

/// Pairs the client with the server of its own user, over the socket of the vault, with no
/// pairing code, and keeps the pairing in its file.
fn pair_over_socket(
    program: Program,
    address: &Address,
    file: Result<PathBuf, Error>,
    timeout: Duration,
) -> Result<String, Error> {
    let Address::Socket(_) = address else {
        return Err(Error::NotPaired {
            program,
            address: address.to_string(),
        });
    };
    let file = file?;
    let access = match program {
        Program::Bridge => ClientAccess::Sign,
        Program::Client | Program::Server => ClientAccess::Full,
    };

    let pairing = pair_here(address, program.name(), access, timeout)?;
    pairing.write(&file)?;

    Ok(pairing.token)
}

/// What a request sends: its method, and the JSON of its body.
pub(crate) enum Request {
    Get,
    Delete,
    Post(Option<String>),
    Put(String),
}

/// The CLI or the bridge with its token: the address of its server, the token that it sends, and
/// the agent of its requests.
///
/// Each request sends the token, and its body as JSON. Each gives the answer as the type that
/// the route answers with, from [`crate::api`], or [`Error::Refused`] for a status other than
/// `2xx`.
pub struct Connection {
    agent: Agent,
    address: Address,
    token: String,
    paired_now: bool,
}

impl Connection {
    pub fn address(&self) -> &Address {
        &self.address
    }

    /// The client token or the service key that each request sends.
    pub fn token(&self) -> &str {
        &self.token
    }

    /// True when [`Client::connect`] paired over the socket to get the client token.
    pub fn paired_now(&self) -> bool {
        self.paired_now
    }

    pub fn get<A: DeserializeOwned>(&self, path: &str) -> Result<A, Error> {
        self.send(Request::Get, path)
    }

    /// Sends a request with no body.
    pub fn post_empty<A: DeserializeOwned>(&self, path: &str) -> Result<A, Error> {
        self.send(Request::Post(None), path)
    }

    pub fn post<A: DeserializeOwned>(&self, path: &str, body: &impl Serialize) -> Result<A, Error> {
        self.send(Request::Post(Some(json_of(body))), path)
    }

    pub fn put<A: DeserializeOwned>(&self, path: &str, body: &impl Serialize) -> Result<A, Error> {
        self.send(Request::Put(json_of(body)), path)
    }

    /// Sends a request whose answer has no body that the client reads.
    pub fn delete(&self, path: &str) -> Result<(), Error> {
        self.send::<IgnoredAny>(Request::Delete, path).map(|_| ())
    }

    fn send<A: DeserializeOwned>(&self, request: Request, path: &str) -> Result<A, Error> {
        exchange(&self.agent, &self.address, Some(&self.token), request, path)
    }
}

/// The JSON of a body. Every body of [`crate::api`] turns to JSON.
pub(crate) fn json_of(body: &impl Serialize) -> String {
    serde_json::to_string(body).expect("a body of the HTTP API turns to JSON")
}

/// Sends one request, with the token when there is one, and decodes the answer: the JSON of an
/// answer with the status `2xx` as `A`, else the error code and the message of the HTTP API. An
/// answer with no body is `null`.
pub(crate) fn exchange<A: DeserializeOwned>(
    agent: &Agent,
    address: &Address,
    token: Option<&str>,
    request: Request,
    path: &str,
) -> Result<A, Error> {
    let url = address.url(path);
    let authorization = token.map(|token| format!("Bearer {token}"));
    let not_reachable = |error: ureq::Error| Error::NotReachable {
        address: address.to_string(),
        reason: error.to_string(),
    };

    let answer = match request {
        Request::Get => with(authorization.as_deref(), agent.get(&url)).call(),
        Request::Delete => with(authorization.as_deref(), agent.delete(&url)).call(),
        Request::Post(None) => with(authorization.as_deref(), agent.post(&url)).send_empty(),
        Request::Post(Some(body)) => with(authorization.as_deref(), agent.post(&url))
            .header("Content-Type", "application/json")
            .send(body),
        Request::Put(body) => with(authorization.as_deref(), agent.put(&url))
            .header("Content-Type", "application/json")
            .send(body),
    };
    let mut answer = answer.map_err(not_reachable)?;
    let status = answer.status().as_u16();
    let text = answer.body_mut().read_to_string().map_err(not_reachable)?;

    if !(200..300).contains(&status) {
        return Err(refused(status, &text));
    }

    // The error quotes no part of the answer, because an answer can hold a secret.
    let body = serde_json::from_str(&text).unwrap_or(Value::Null);
    serde_json::from_value(body).map_err(|_| Error::Answer {
        address: address.to_string(),
    })
}

// @lat: [[overview#The contract of the HTTP API]]
/// The error of an answer with a status other than `2xx`: the code and the message of its body,
/// or the status alone for a field that the body does not have.
fn refused(status: u16, text: &str) -> Error {
    let body: ErrorBody = serde_json::from_str(text).unwrap_or_default();
    let code = match body.error.is_empty() {
        true => "failed".to_owned(),
        false => body.error,
    };
    let message = match body.message.is_empty() {
        true => format!("the server answered with the status {status}"),
        false => body.message,
    };

    Error::Refused {
        status,
        code,
        message,
    }
}

/// The request with the header `Authorization` when there is a token.
fn with<Body>(authorization: Option<&str>, request: RequestBuilder<Body>) -> RequestBuilder<Body> {
    match authorization {
        Some(authorization) => request.header("Authorization", authorization),
        None => request,
    }
}
