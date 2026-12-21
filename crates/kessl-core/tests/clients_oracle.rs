//! This oracle owns the paired clients of a vault: what `Clients` gives for each call of a
//! sequence over time, from its pairing codes, its pairings, its client tokens, its list, and its
//! removals. It owns `src/vault/clients.rs`.
//!
//! ```text
//! clients.pairing_code("phone", Full, t)   // a code that starts with the id, and ends at t + 600
//! clients.pair(&code, t + 599)             // the phone, paired at t + 599, with a token that starts with its id
//! clients.pair(&code, t + 599)             // wrong_code: the code is used
//! clients.access_of(&token)                // Some(Full), until the phone is removed
//! clients.list(t + 600)                    // no waiting code that ended at t + 600, sorted by name and then id
//! ```
//!
//! A pairing code ends ten minutes after it was made. What does a code that ended give when the
//! clock of the host goes back before its end? It pairs, because a code works while the time
//! is before its end, unless a pairing code made after the end removed it.
//!
//! Three parts decide each answer. The client is what `pairing_code` or `pair_here` makes: a
//! name, an access, and a file in the storage. Its state is waiting, with the end of its code,
//! or paired, with the time it paired. The text of a call is a pairing code, a client token, an
//! id, or any other text, and only the text of a client that is in the state the call needs
//! does anything.
//!
//! - A code pairs once, while it lasts. For every sequence of calls, `pair(code, now)` pairs the
//!   client of the code, with `paired` set to `now` and a token that starts with its id,
//!   exactly when `pairing_code` made the code, nobody paired with it yet, its client was not
//!   removed, and `now` is before its end, ten minutes after it was made (ADR-0020, "A pairing
//!   code works once, for ten minutes"; docs/reference/api.md, `wrong_code`). A new code
//!   removes every code that has ended at its time, for good. Every other text gets
//!   `wrong_code` and changes nothing. A new code starts with the id of its client.
//! - A token gives its client's access until removal. For every text, `access_of` gives the
//!   access of the client that paired with it while that client is in the storage, and `None`
//!   for every other text: a pairing code, the token of a removed client, or a token that
//!   starts with the id of another client (lat.md/clients.md, "Pairing").
//! - The list and removal. For every time, `list` gives the paired clients and the clients whose
//!   code has not ended, each with its name, its access, and `paired` or `expires`, sorted by
//!   name and then id. `remove` takes a client or a waiting code out of the storage, and gives
//!   `no_client` for every other id (docs/reference/api.md, "Routes"). A file of the folder
//!   `clients` whose name is no client id is no client: the list leaves it out, and no code,
//!   token, or id reaches it (lat.md/storage.md, "The layout": `clients/<client id>.json`).
//! - Names. For every name, `pairing_code` and `pair_here` refuse a name that is empty, has
//!   more than 64 characters, or has a control character, a bidirectional control, or a line or
//!   paragraph separator, with `invalid_name`, and store nothing. They take every other name as
//!   it is (docs/reference/api.md, `invalid_name`).
//! - No panic. For every call and every time in `u64`, `Clients` answers and does not panic.
//!
//! Decision by Charlike Mike Reagent (GitHub tunnckoCore), 2026-12-21: the end of a code stops
//! at `u64::MAX`; a code works while the time is before its end, also on a clock that went
//! back, but a new code removes every code that has ended at its time, for good; a name has no
//! bidirectional control (U+202A to U+202E, U+2066 to U+2069) and no line or paragraph
//! separator (U+2028, U+2029); the list is sorted by name and then id; a file of the folder
//! `clients` whose name is no client id is no client.
//!
//! The model is a list of the clients in the order they were made, with the name, the access,
//! the state, and whether the storage holds the file of each. The histories are sequences of
//! calls that name a client by that order, such as the code of the second client or the token
//! of the first, with a clock that goes forward, stands still, goes back, or reaches the end of
//! `u64`. Names are valid four times in five, and else empty, too long, or with a control or a
//! layout character. Some calls put a file in the folder `clients` under a name that is no
//! client id, with the record of a paired or a waiting client in it, as a writer of the
//! storage can, and later calls send its token, its code, or its name. The driver calls the
//! real `Clients` on a storage in the memory of the process. It keeps the code, the token, and
//! the id that each client got, so a call can name them, and it records each result, with the
//! clients of a list named by their order. The ids are random, so for a list it records the
//! names in the order of the list and whether the ids rise where two names are the same. The
//! check compares each result under its law.
//!
//! The clock of the driver is the time that each call takes, so a code ends by the time of the
//! calls and by nothing else. The storage never fails, and a file whose name is a client id but
//! whose content is no record of a client is outside these laws.

use std::collections::BTreeMap;

use kessl_core::vault::{ClientAccess, Clients, Error, Storage};
use orckales_core::proptest::prelude::*;
use orckales_core::serde_json::{Value, json};
use orckales_core::{
    Histories, HistoryRef, Law, Observation, Observer, Oracle, Property, Trace, Verdict, caught,
    differs, oracle_property, violation,
};

const PAIRS_ONCE: &str = "a code pairs once, while it lasts";
const TOKEN_ACCESS: &str = "a token gives its client's access until removal";
const LIST_AND_REMOVAL: &str = "the list and removal";
const NAMES: &str = "names";
const NO_PANIC: &str = "no panic";

const A_CODE_THAT_ENDED: &str = "a code that ended";
const A_CODE_USED_TWICE: &str = "a code used twice";
const A_REMOVED_CLIENT: &str = "a removed client";
const A_CLOCK_THAT_WENT_BACK: &str = "a clock that went back";
const THE_END_OF_TIME: &str = "the end of u64";
const A_REFUSED_NAME: &str = "a refused name";
const TWO_CLIENTS_OF_ONE_NAME: &str = "two clients of one name";
const A_FILE_THAT_IS_NO_CLIENT: &str = "a file that is no client";

/// The seconds that a pairing code works (ADR-0020).
const CODE_LASTS: u64 = 600;

const NOW: u64 = 1_766_188_800;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Access {
    Full,
    Sign,
}

impl Access {
    fn production(self) -> ClientAccess {
        match self {
            Self::Full => ClientAccess::Full,
            Self::Sign => ClientAccess::Sign,
        }
    }

    fn text(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Sign => "sign",
        }
    }
}

/// A text that a call sends, by the client it names in the order they were made.
#[derive(Clone, Debug)]
enum Text {
    /// The pairing code of a client, when `pairing_code` made it.
    CodeOf(usize),
    /// The client token of a client, when it paired.
    TokenOf(usize),
    /// The id of a client, then hex that is the rest of no code and no token.
    WrongRest(usize),
    /// The name of a planted file, then the rest of the code or the token that its record holds.
    Planted(usize),
    /// Any other text.
    Other(String),
}

/// An id that `remove` sends.
#[derive(Clone, Debug)]
enum Id {
    Of(usize),
    /// The name of a planted file.
    Planted(usize),
    Other(String),
}

#[derive(Clone, Debug)]
enum Call {
    /// A file in the folder of the clients whose name is no client id, with the record of a
    /// client in it: a paired one with a token, or a waiting one with a code.
    Plant {
        name: String,
        paired: bool,
    },
    MakeCode {
        name: String,
        access: Access,
        at: u64,
    },
    PairHere {
        name: String,
        access: Access,
        at: u64,
    },
    Pair {
        text: Text,
        at: u64,
    },
    AccessOf {
        text: Text,
    },
    List {
        at: u64,
    },
    Remove {
        id: Id,
    },
}

/// The state of a client in the model.
#[derive(Clone, Debug, PartialEq, Eq)]
enum State {
    Waiting { end: u64 },
    Paired { at: u64 },
}

#[derive(Clone, Debug)]
struct ModelClient {
    name: String,
    access: Access,
    state: State,
    /// Whether `pairing_code` made it, so that it has a code.
    has_code: bool,
    /// Whether the storage holds its file.
    stored: bool,
}

/// A client of a list in the model: its index, name, access, `paired`, and `expires`.
type ListedClient = (usize, String, Access, Option<u64>, Option<u64>);

/// What the model owes one call.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Owed {
    /// A new client: its index, name, access, `paired`, and `expires`.
    Made {
        client: usize,
        name: String,
        access: Access,
        paired: Option<u64>,
        expires: Option<u64>,
    },
    /// A pairing of a client at a time.
    Paired {
        client: usize,
        name: String,
        access: Access,
        at: u64,
    },
    Refused(&'static str),
    Access(Option<Access>),
    /// The listed clients by index, with their name, access, `paired`, and `expires`.
    Listed(Vec<ListedClient>),
    Removed,
    Planted,
}

/// A name that a client may have: from 1 to 64 characters, with no control character, no
/// bidirectional control, and no line or paragraph separator (docs/reference/api.md,
/// `invalid_name`, and the decision on layout characters).
fn is_client_name(name: &str) -> bool {
    let is_layout = |character: char| matches!(character, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{2028}' | '\u{2029}');

    (1..=64).contains(&name.chars().count())
        && !name
            .chars()
            .any(|character| character.is_control() || is_layout(character))
}

/// The client that an index names, among the clients made so far: the index modulo their count.
fn named(index: usize, clients: &[ModelClient]) -> Option<usize> {
    (!clients.is_empty()).then(|| index % clients.len())
}

/// Every result that the calls of a history owe, one for each call.
fn model(calls: &[Call]) -> Vec<Owed> {
    let mut clients: Vec<ModelClient> = Vec::new();
    let mut owed = Vec::new();

    for call in calls {
        owed.push(match call {
            // A file whose name is no client id is no client, so it changes nothing.
            Call::Plant { .. } => Owed::Planted,
            Call::MakeCode { name, access, at } => {
                if !is_client_name(name) {
                    Owed::Refused("invalid_name")
                } else {
                    // A new pairing code first removes every code that ended at its time.
                    for client in clients.iter_mut() {
                        if matches!(client.state, State::Waiting { end } if *at >= end) {
                            client.stored = false;
                        }
                    }
                    let end = at.saturating_add(CODE_LASTS);
                    clients.push(ModelClient {
                        name: name.clone(),
                        access: *access,
                        state: State::Waiting { end },
                        has_code: true,
                        stored: true,
                    });
                    Owed::Made {
                        client: clients.len() - 1,
                        name: name.clone(),
                        access: *access,
                        paired: None,
                        expires: Some(end),
                    }
                }
            }
            Call::PairHere { name, access, at } => match is_client_name(name) {
                false => Owed::Refused("invalid_name"),
                true => {
                    clients.push(ModelClient {
                        name: name.clone(),
                        access: *access,
                        state: State::Paired { at: *at },
                        has_code: false,
                        stored: true,
                    });
                    Owed::Made {
                        client: clients.len() - 1,
                        name: name.clone(),
                        access: *access,
                        paired: Some(*at),
                        expires: None,
                    }
                }
            },
            Call::Pair {
                text: Text::CodeOf(index),
                at,
            } => match named(*index, &clients) {
                Some(client)
                    if {
                        let it = &clients[client];
                        it.has_code
                            && it.stored
                            && matches!(it.state, State::Waiting { end } if *at < end)
                    } =>
                {
                    clients[client].state = State::Paired { at: *at };
                    let it = &clients[client];
                    Owed::Paired {
                        client,
                        name: it.name.clone(),
                        access: it.access,
                        at: *at,
                    }
                }
                _ => Owed::Refused("wrong_code"),
            },
            Call::Pair { .. } => Owed::Refused("wrong_code"),
            Call::AccessOf {
                text: Text::TokenOf(index),
            } => match named(*index, &clients) {
                Some(client)
                    if clients[client].stored
                        && matches!(clients[client].state, State::Paired { .. }) =>
                {
                    Owed::Access(Some(clients[client].access))
                }
                _ => Owed::Access(None),
            },
            Call::AccessOf { .. } => Owed::Access(None),
            Call::List { at } => Owed::Listed(
                clients
                    .iter()
                    .enumerate()
                    .filter(|(_, client)| client.stored)
                    .filter_map(|(index, client)| match client.state {
                        State::Paired { at: paired } => Some((
                            index,
                            client.name.clone(),
                            client.access,
                            Some(paired),
                            None,
                        )),
                        State::Waiting { end } if *at < end => {
                            Some((index, client.name.clone(), client.access, None, Some(end)))
                        }
                        State::Waiting { .. } => None,
                    })
                    .collect(),
            ),
            Call::Remove { id: Id::Of(index) } => match named(*index, &clients) {
                Some(client) if clients[client].stored => {
                    clients[client].stored = false;
                    Owed::Removed
                }
                _ => Owed::Refused("no_client"),
            },
            Call::Remove { .. } => Owed::Refused("no_client"),
        });
    }

    owed
}

fn law_of(call: &Call, owed: &Owed) -> &'static str {
    match (call, owed) {
        (_, Owed::Refused("invalid_name")) => NAMES,
        (Call::MakeCode { .. } | Call::PairHere { .. }, _) => NAMES,
        (Call::Pair { .. }, _) => PAIRS_ONCE,
        (Call::AccessOf { .. }, _) => TOKEN_ACCESS,
        (Call::List { .. } | Call::Remove { .. } | Call::Plant { .. }, _) => LIST_AND_REMOVAL,
    }
}

/// The name of an error as the API writes it.
fn code_of(error: &Error) -> String {
    match error {
        Error::WrongCode => "wrong_code".to_owned(),
        Error::InvalidClientName => "invalid_name".to_owned(),
        Error::NoClient => "no_client".to_owned(),
        other => format!("other: {other}"),
    }
}

fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// What a client got: its id, and the code and the token that it has.
#[derive(Default, Clone)]
struct Got {
    id: String,
    code: Option<String>,
    token: Option<String>,
}

/// The real `Clients`, and what each client that it made got, in the order they were made.
struct Machine {
    clients: Clients,
    got: Vec<Got>,
    storage: Storage,
    /// The names of the planted files, and whether each holds a paired client.
    planted: Vec<(String, bool)>,
}

impl Machine {
    fn index_of(&self, id: &str) -> Option<usize> {
        self.got.iter().position(|got| got.id == id)
    }

    /// The text of a call. A text of a client that has no such text is one that nothing holds.
    fn text(&self, text: &Text) -> String {
        let client =
            |index: usize| (!self.got.is_empty()).then(|| &self.got[index % self.got.len()]);
        match text {
            Text::CodeOf(index) => client(*index)
                .and_then(|got| got.code.clone())
                .unwrap_or_else(|| "no code".to_owned()),
            Text::TokenOf(index) => client(*index)
                .and_then(|got| got.token.clone())
                .unwrap_or_else(|| "no token".to_owned()),
            Text::WrongRest(index) => match client(*index) {
                Some(got) => format!("{}{}", got.id, "0".repeat(64)),
                None => "0".repeat(80),
            },
            Text::Planted(index) => match self.planted.is_empty() {
                true => "planted nothing".to_owned(),
                false => {
                    let (name, paired) = &self.planted[index % self.planted.len()];
                    planted_secret(name, *paired)
                }
            },
            Text::Other(text) => text.clone(),
        }
    }

    fn made(
        &mut self,
        client: &kessl_core::vault::Client,
        code: Option<String>,
        token: Option<String>,
    ) -> Value {
        let code_ok = code
            .as_ref()
            .is_none_or(|code| is_hex(code, 48) && code.starts_with(&client.id));
        let token_ok = token
            .as_ref()
            .is_none_or(|token| is_hex(token, 80) && token.starts_with(&client.id));
        self.got.push(Got {
            id: client.id.clone(),
            code,
            token,
        });
        json!({
            "client": self.got.len() - 1,
            "name": client.name,
            "access": client.access.to_string(),
            "paired": client.paired,
            "expires": client.expires,
            "id_ok": is_hex(&client.id, 16),
            "code_ok": code_ok,
            "token_ok": token_ok,
        })
    }

    async fn call(&mut self, call: &Call) -> Value {
        match call {
            Call::Plant { name, paired } => {
                self.plant(name, *paired).await;
                json!({ "planted": true })
            }
            Call::MakeCode { name, access, at } => match self
                .clients
                .pairing_code(name, access.production(), *at)
                .await
            {
                Ok(made) => self.made(&made.client, Some(made.code), None),
                Err(error) => json!({ "error": code_of(&error) }),
            },
            Call::PairHere { name, access, at } => {
                match self.clients.pair_here(name, access.production(), *at).await {
                    Ok(paired) => self.made(&paired.client, None, Some(paired.token)),
                    Err(error) => json!({ "error": code_of(&error) }),
                }
            }
            Call::Pair { text, at } => {
                let text = self.text(text);
                match self.clients.pair(&text, *at).await {
                    Ok(paired) => {
                        let index = self.index_of(&paired.client.id);
                        let token_ok = is_hex(&paired.token, 80)
                            && paired.token.starts_with(&paired.client.id);
                        if let Some(index) = index {
                            self.got[index].token = Some(paired.token.clone());
                        }
                        json!({
                            "client": index,
                            "name": paired.client.name,
                            "access": paired.client.access.to_string(),
                            "paired": paired.client.paired,
                            "expires": paired.client.expires,
                            "token_ok": token_ok,
                        })
                    }
                    Err(error) => json!({ "error": code_of(&error) }),
                }
            }
            Call::AccessOf { text } => {
                let text = self.text(text);
                match self.clients.access_of(&text).await {
                    Ok(access) => json!({ "access": access.map(|access| access.to_string()) }),
                    Err(error) => json!({ "error": code_of(&error) }),
                }
            }
            Call::List { at } => match self.clients.list(*at).await {
                Ok(list) => {
                    // The ids are random, so the trace keeps the clients in the order they were
                    // made, the names in the order of the list, and whether the ids rise where
                    // two clients of the list have one name.
                    let mut listed: Vec<Value> = list
                        .iter()
                        .map(|client| {
                            json!({
                                "client": self.index_of(&client.id),
                                "name": client.name,
                                "access": client.access.to_string(),
                                "paired": client.paired,
                                "expires": client.expires,
                            })
                        })
                        .collect();
                    listed.sort_by_key(|client| client["client"].as_u64());
                    let names: Vec<&str> = list.iter().map(|client| client.name.as_str()).collect();
                    let ids_rise = list
                        .windows(2)
                        .all(|pair| pair[0].name != pair[1].name || pair[0].id < pair[1].id);
                    json!({ "listed": listed, "names": names, "ids_rise": ids_rise })
                }
                Err(error) => json!({ "error": code_of(&error) }),
            },
            Call::Remove { id } => {
                let id = match id {
                    Id::Of(index) if !self.got.is_empty() => {
                        self.got[index % self.got.len()].id.clone()
                    }
                    Id::Of(_) => "0".repeat(16),
                    Id::Planted(index) if !self.planted.is_empty() => {
                        self.planted[index % self.planted.len()].0.clone()
                    }
                    Id::Planted(_) => "planted nothing".to_owned(),
                    Id::Other(text) => text.clone(),
                };
                match self.clients.remove(&id).await {
                    Ok(()) => json!({ "removed": true }),
                    Err(error) => json!({ "error": code_of(&error) }),
                }
            }
        }
    }
}

/// The code or the token that the record of a planted file holds: its name, then zeros.
fn planted_secret(name: &str, paired: bool) -> String {
    format!("{name}{}", "0".repeat(if paired { 64 } else { 32 }))
}

impl Machine {
    /// Writes a file in the folder of the clients with the record of a client, as a writer of
    /// the storage can, under a name that is no client id.
    async fn plant(&mut self, name: &str, paired: bool) {
        use object_store::ObjectStoreExt;
        use sha2::{Digest, Sha256};

        let hash = hex::encode(Sha256::digest(planted_secret(name, paired).as_bytes()));
        let record = match paired {
            true => {
                json!({"version": 1, "name": "planted", "access": "full", "token_hash": hash, "paired": NOW})
            }
            false => {
                json!({"version": 1, "name": "planted", "access": "full", "code_hash": hash, "expires": u64::MAX})
            }
        };
        let path = object_store::path::Path::from_iter(["clients", &format!("{name}.json")]);
        self.storage
            .put(&path, record.to_string().into_bytes().into())
            .await
            .unwrap();
        self.planted.push((name.to_owned(), paired));
    }
}

/// The result that the model owes, as the driver records it.
fn owed_value(owed: &Owed) -> Value {
    match owed {
        Owed::Made {
            client,
            name,
            access,
            paired,
            expires,
        } => json!({
            "client": client, "name": name, "access": access.text(), "paired": paired, "expires": expires,
            "id_ok": true, "code_ok": true, "token_ok": true,
        }),
        Owed::Paired {
            client,
            name,
            access,
            at,
        } => json!({
            "client": client, "name": name, "access": access.text(), "paired": at, "expires": null, "token_ok": true,
        }),
        Owed::Refused(code) => json!({ "error": code }),
        Owed::Access(access) => json!({ "access": access.map(Access::text) }),
        Owed::Listed(_) => Value::Null,
        Owed::Removed => json!({ "removed": true }),
        Owed::Planted => json!({ "planted": true }),
    }
}

/// A list owes its clients, and its order: by name, and by id where two clients have one name.
fn check_list(law: &str, observed: &Value, owed: &[ListedClient]) -> Verdict {
    let owed_clients: Vec<Value> = owed
        .iter()
        .map(|(client, name, access, paired, expires)| {
            json!({"client": client, "name": name, "access": access.text(), "paired": paired, "expires": expires})
        })
        .collect();

    differs("result", law, &observed["listed"], owed_clients).and(|| {
        let names: Vec<&str> = observed["names"]
            .as_array()
            .map(|names| names.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let in_order = names.windows(2).all(|pair| pair[0] <= pair[1]);
        match (in_order, observed["ids_rise"].as_bool()) {
            (true, Some(true)) => Verdict::Pass,
            _ => violation(
                "result",
                law,
                &format!("the list is not sorted by name and then id: {observed}"),
            ),
        }
    })
}

struct PairedClients;

impl Oracle for PairedClients {
    type History = Vec<Call>;
    type Expected = Vec<Owed>;

    fn model(&self, calls: &Vec<Call>, _trace: &Trace) -> Vec<Owed> {
        model(calls)
    }

    fn driver(&self, calls: &Vec<Call>, observe: &mut Observer) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime on this thread");
        let storage = kessl_core::vault::storage_from_url("memory:///", []).unwrap();
        let mut machine = Machine {
            storage: storage.clone(),
            planted: Vec::new(),
            clients: Clients::new(storage),
            got: Vec::new(),
        };

        for call in calls {
            match caught(|| runtime.block_on(machine.call(call))) {
                Ok(result) => observe.observe("result", result),
                Err(panic) => {
                    observe.observe("panic", panic);
                    return;
                }
            }
        }
    }

    fn check(&self, calls: &Vec<Call>, trace: &Trace, expected: &Vec<Owed>) -> Verdict {
        let mut verdict = differs("panic", NO_PANIC, trace.first("panic"), None::<&str>);
        let results = trace.at("result");

        for (index, (call, owed)) in calls.iter().zip(expected).enumerate() {
            let law = law_of(call, owed);
            let Some(result) = results.get(index).copied() else {
                return verdict.and(|| violation("result", law, "a call got no result"));
            };
            verdict = verdict.and(|| match owed {
                Owed::Listed(listed) => check_list(law, result, listed),
                _ => differs("result", law, result, owed_value(owed)),
            });
        }

        verdict
    }

    fn reached(&self, calls: &Vec<Call>, _trace: &Trace, expected: &Vec<Owed>) -> Vec<String> {
        let mut states = Vec::new();
        let mut latest = 0u64;
        let mut tried_codes: BTreeMap<usize, usize> = BTreeMap::new();
        let mut names: BTreeMap<&str, usize> = BTreeMap::new();
        let mut made: Vec<u64> = Vec::new();

        for (call, owed) in calls.iter().zip(expected) {
            let at = match call {
                Call::MakeCode { at, .. }
                | Call::PairHere { at, .. }
                | Call::Pair { at, .. }
                | Call::List { at } => Some(*at),
                _ => None,
            };
            if let Some(at) = at {
                if at < latest {
                    states.push(A_CLOCK_THAT_WENT_BACK);
                }
                if at > u64::MAX - CODE_LASTS {
                    states.push(THE_END_OF_TIME);
                }
                latest = latest.max(at);
            }
            match (call, owed) {
                (_, Owed::Refused("invalid_name")) => states.push(A_REFUSED_NAME),
                (Call::MakeCode { name, at, .. }, Owed::Made { .. }) => {
                    made.push(*at);
                    *names.entry(name).or_default() += 1;
                }
                (Call::PairHere { name, at, .. }, Owed::Made { .. }) => {
                    made.push(*at);
                    *names.entry(name).or_default() += 1;
                }
                (
                    Call::Pair {
                        text: Text::CodeOf(index),
                        at,
                    },
                    _,
                ) if !made.is_empty() => {
                    let client = index % made.len();
                    let tries = tried_codes.entry(client).or_default();
                    *tries += 1;
                    if *tries == 2 {
                        states.push(A_CODE_USED_TWICE);
                    }
                    if *at >= made[client].saturating_add(CODE_LASTS) {
                        states.push(A_CODE_THAT_ENDED);
                    }
                }
                (Call::Remove { .. }, Owed::Removed) => states.push(A_REMOVED_CLIENT),
                (Call::Plant { .. }, _) => states.push(A_FILE_THAT_IS_NO_CLIENT),
                _ => {}
            }
        }
        if names.values().any(|count| *count > 1) {
            states.push(TWO_CLIENTS_OF_ONE_NAME);
        }
        states.sort_unstable();
        states.dedup();

        states.into_iter().map(str::to_owned).collect()
    }
}

// Grammar.

fn access() -> impl Strategy<Value = Access> {
    prop_oneof![Just(Access::Full), Just(Access::Sign)]
}

/// A name: one that a client may have four times in five, else empty, too long, or with a
/// control or a layout character.
fn name() -> impl Strategy<Value = String> {
    let layout = prop::sample::select(
        &[
            '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
            '\u{2068}', '\u{2069}', '\u{2028}', '\u{2029}',
        ][..],
    );
    prop_oneof![
        4 => prop_oneof!["[a-z]{1,3}", "\\PC{1,64}", Just("x".repeat(64)), Just("é".repeat(64))],
        1 => prop_oneof![
            Just(String::new()),
            "\\PC{65,70}",
            ("\\PC{0,10}", "\\p{Cc}", "\\PC{0,10}").prop_map(|(head, control, tail)| format!("{head}{control}{tail}")),
            ("[a-z]{0,10}", layout, "[a-z]{0,10}").prop_map(|(head, layout, tail)| format!("{head}{layout}{tail}")),
        ],
    ]
}

/// The name of a file that is no client id: hex of another length than 16, 16 characters with a
/// letter that is no hex digit, or 16 hex digits in uppercase.
fn planted_name() -> impl Strategy<Value = String> {
    prop_oneof![
        prop_oneof!["[0-9a-f]{1,15}", "[0-9a-f]{17,24}"],
        ("[0-9a-f]{0,15}", "[g-z]")
            .prop_map(|(head, odd)| format!("{head}{odd}{}", "0".repeat(15 - head.len()))),
        "[0-9A-F]{15}[A-F]",
    ]
}
fn text() -> impl Strategy<Value = Text> {
    prop_oneof![
        4 => any::<usize>().prop_map(Text::CodeOf),
        3 => any::<usize>().prop_map(Text::TokenOf),
        1 => any::<usize>().prop_map(Text::WrongRest),
        1 => prop_oneof!["\\PC{0,20}", "[0-9a-f]{16,80}"].prop_map(Text::Other),
        1 => any::<usize>().prop_map(Text::Planted),
    ]
}

/// A step of the clock: forward, still, back, or to the end of `u64`.
#[derive(Clone, Debug)]
enum Step {
    Forward(u64),
    Back(u64),
    End(u64),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        8 => prop_oneof![0u64..3, 595u64..605, 0u64..2000].prop_map(Step::Forward),
        2 => (0u64..2000).prop_map(Step::Back),
        1 => (0u64..CODE_LASTS + 5).prop_map(Step::End),
    ]
}

/// A call before its time, with a slot for the time.
#[derive(Clone, Debug)]
enum Shape {
    MakeCode(String, Access),
    PairHere(String, Access),
    Pair(Text),
    AccessOf(Text),
    List,
    Remove(Id),
    Plant(String, bool),
}

fn shape() -> impl Strategy<Value = Shape> {
    prop_oneof![
        4 => (name(), access()).prop_map(|(name, access)| Shape::MakeCode(name, access)),
        2 => (name(), access()).prop_map(|(name, access)| Shape::PairHere(name, access)),
        4 => text().prop_map(Shape::Pair),
        3 => text().prop_map(Shape::AccessOf),
        2 => Just(Shape::List),
        2 => prop_oneof![3 => any::<usize>().prop_map(Id::Of), 1 => any::<usize>().prop_map(Id::Planted), 1 => "\\PC{0,20}".prop_map(Id::Other)].prop_map(Shape::Remove),
        1 => (planted_name(), any::<bool>()).prop_map(|(name, paired)| Shape::Plant(name, paired)),
    ]
}

/// The calls with their times: the clock starts at `NOW` and takes each step before its call.
fn timed(shapes: Vec<(Step, Shape)>) -> Vec<Call> {
    let mut clock = NOW;
    shapes
        .into_iter()
        .map(|(step, shape)| {
            clock = match step {
                Step::Forward(seconds) => clock.saturating_add(seconds),
                Step::Back(seconds) => clock.saturating_sub(seconds),
                Step::End(seconds) => u64::MAX - seconds,
            };
            match shape {
                Shape::MakeCode(name, access) => Call::MakeCode {
                    name,
                    access,
                    at: clock,
                },
                Shape::PairHere(name, access) => Call::PairHere {
                    name,
                    access,
                    at: clock,
                },
                Shape::Pair(text) => Call::Pair { text, at: clock },
                Shape::AccessOf(text) => Call::AccessOf { text },
                Shape::List => Call::List { at: clock },
                Shape::Remove(id) => Call::Remove { id },
                Shape::Plant(name, paired) => Call::Plant { name, paired },
            }
        })
        .collect()
}

fn calls() -> impl Strategy<Value = Vec<Call>> {
    prop::collection::vec((step(), shape()), 1..24).prop_map(timed)
}

/// The base, then a code that pairs once, is used again, ends, and comes back on a clock that
/// went back; a client removed; two clients of one name; refused names; and the end of `u64`.
fn every_edge(base: &[Call]) -> Vec<Call> {
    let n = base
        .iter()
        .filter(|call| matches!(call, Call::MakeCode { name, .. } | Call::PairHere { name, .. } if is_client_name(name)))
        .count();
    let name = base
        .iter()
        .find_map(|call| match call {
            Call::MakeCode { name, .. } | Call::PairHere { name, .. } if is_client_name(name) => {
                Some(name.clone())
            }
            _ => None,
        })
        .unwrap_or_else(|| "phone".to_owned());
    let t = NOW + 10_000_000;
    let mut calls = base.to_vec();
    calls.extend([
        Call::MakeCode {
            name: name.clone(),
            access: Access::Full,
            at: t,
        },
        Call::MakeCode {
            name: name.clone(),
            access: Access::Sign,
            at: t,
        },
        Call::Pair {
            text: Text::CodeOf(n),
            at: t + CODE_LASTS - 1,
        },
        Call::Pair {
            text: Text::CodeOf(n),
            at: t + CODE_LASTS - 1,
        },
        Call::AccessOf {
            text: Text::TokenOf(n),
        },
        Call::List { at: t + CODE_LASTS },
        Call::Pair {
            text: Text::CodeOf(n + 1),
            at: t + CODE_LASTS,
        },
        Call::Pair {
            text: Text::CodeOf(n + 1),
            at: t + 1,
        },
        Call::Remove { id: Id::Of(n) },
        Call::AccessOf {
            text: Text::TokenOf(n),
        },
        Call::Remove { id: Id::Of(n) },
        Call::MakeCode {
            name: String::new(),
            access: Access::Full,
            at: t,
        },
        Call::PairHere {
            name: "a\u{202E}b".to_owned(),
            access: Access::Sign,
            at: t,
        },
        Call::MakeCode {
            name: name.clone(),
            access: Access::Full,
            at: u64::MAX,
        },
        Call::List { at: u64::MAX - 1 },
        Call::Plant {
            name: "0123456789abcde".to_owned(),
            paired: true,
        },
        Call::Plant {
            name: "0123456789abcdeg".to_owned(),
            paired: false,
        },
        Call::AccessOf {
            text: Text::Planted(0),
        },
        Call::Pair {
            text: Text::Planted(1),
            at: t,
        },
        Call::Remove { id: Id::Planted(1) },
        Call::List { at: t },
    ]);

    calls
}

/// A copy of the clean trace with the result of the first call that `pick` names changed.
fn with_result(
    trace: &Trace,
    calls: &[Call],
    pick: impl Fn(&Call) -> bool,
    change: impl Fn(&mut Value),
) -> Option<Trace> {
    let index = calls.iter().position(pick)?;
    let mut observations = trace.observations().to_vec();
    let slot = observations
        .iter_mut()
        .filter(|observation| observation.checkpoint == "result")
        .nth(index)?;
    change(&mut slot.value);

    Some(Trace::new(observations))
}

/// The number of calls that `every_edge` adds after the base.
const EDGE_CALLS: usize = 21;

/// The position of the call of `every_edge` at this place after the base.
fn edge(calls: &[Call], place: usize) -> usize {
    calls.len() - EDGE_CALLS + place
}

oracle_property!(
    paired_clients,
    Property {
        id: "paired-clients",
        law: Law {
            statement: "A code pairs once, while it lasts: for every sequence of calls, pair(code, now) pairs the client of the code, with paired set to now and a token that starts with its id, exactly when pairing_code made the code, nobody paired with it yet, its client was not removed, and now is before its end, ten minutes after it was made; a new code removes every code that has ended at its time, for good; every other text gets wrong_code and changes nothing; a new code starts with the id of its client. A token gives its client's access until removal: access_of gives the access of the client that paired with the text while that client is in the storage, and None for every other text. The list and removal: list gives the paired clients and the clients whose code has not ended, each with its name, its access, and paired or expires, sorted by name and then id; remove takes a client or a waiting code out of the storage, and gives no_client for every other id; a file of the folder clients whose name is no client id is no client: the list leaves it out, and no code, token, or id reaches it. Names: pairing_code and pair_here refuse a name that is empty, has more than 64 characters, or has a control character, a bidirectional control, or a line or paragraph separator, with invalid_name, and store nothing, and take every other name as it is. No panic: Clients answers every call at every time in u64.",
            authority: "lat.md/adr/0020-every-client-pairs-with-its-server.md; lat.md/clients.md, \"Pairing\"; docs/reference/api.md, \"Routes\" and \"Errors\". Decision by Charlike Mike Reagent (GitHub tunnckoCore), 2026-12-21: the end of a code stops at u64::MAX; a code works while the time is before its end, also on a clock that went back; a name has no bidirectional control (U+202A to U+202E, U+2066 to U+2069) and no line or paragraph separator (U+2028, U+2029); the list is sorted by name and then id; a new code removes every code that has ended at its time, for good; a file of the folder clients whose name is no client id is no client.",
            limits: "The storage never fails, and a file whose name is a client id but whose content is no record of a client is outside these laws.",
        },
        owns: &["src/vault/clients.rs"],
        oracle: PairedClients,
        histories: Histories::generated(calls())
            .runs(100)
            .fixed_seeds(&[1, 2])
            .state(A_CODE_THAT_ENDED)
            .state(A_CODE_USED_TWICE)
            .state(A_REMOVED_CLIENT)
            .state(A_CLOCK_THAT_WENT_BACK)
            .state(THE_END_OF_TIME)
            .state(A_REFUSED_NAME)
            .state(TWO_CLIENTS_OF_ONE_NAME)
            .state(A_FILE_THAT_IS_NO_CLIENT)
            .constructed(
                "every edge of a code and a client",
                &[A_CODE_THAT_ENDED, A_CODE_USED_TWICE, A_REMOVED_CLIENT, A_CLOCK_THAT_WENT_BACK, THE_END_OF_TIME, A_REFUSED_NAME, TWO_CLIENTS_OF_ONE_NAME, A_FILE_THAT_IS_NO_CLIENT],
                |base| every_edge(base),
            ),
        work: None,
    }
    .calibrate_trace(
        "a used code pairs again",
        PAIRS_ONCE,
        HistoryRef::Constructed("every edge of a code and a client"),
        |trace, calls| {
            let index = edge(calls, 3);
            with_result(trace, calls, |call| std::ptr::eq(call, &calls[index]), |result| {
                *result = json!({"client": 0, "name": "x", "access": "full", "paired": 1, "expires": null, "token_ok": true});
            })
        },
    )
    .calibrate_trace(
        "a removed client keeps its access",
        TOKEN_ACCESS,
        HistoryRef::Constructed("every edge of a code and a client"),
        |trace, calls| {
            let index = edge(calls, 9);
            with_result(trace, calls, |call| std::ptr::eq(call, &calls[index]), |result| {
                *result = json!({"access": "full"});
            })
        },
    )
    .calibrate_trace(
        "the list shows a code that ended",
        LIST_AND_REMOVAL,
        HistoryRef::Constructed("every edge of a code and a client"),
        |trace, calls| {
            let index = edge(calls, 5);
            with_result(trace, calls, |call| std::ptr::eq(call, &calls[index]), |result| {
                let listed = result["listed"].as_array_mut().unwrap();
                listed.push(json!({"client": 999, "name": "ended", "access": "sign", "paired": null, "expires": 1}));
            })
        },
    )
    .calibrate_trace(
        "a name with a right-to-left override is taken",
        NAMES,
        HistoryRef::Constructed("every edge of a code and a client"),
        |trace, calls| {
            let index = edge(calls, 12);
            with_result(trace, calls, |call| std::ptr::eq(call, &calls[index]), |result| {
                *result = json!({"client": 0, "name": "a\u{202E}b", "access": "sign", "paired": 0, "expires": null, "id_ok": true, "code_ok": true, "token_ok": true});
            })
        },
    )
    .calibrate_trace(
        "pairing_code panics at the end of u64",
        NO_PANIC,
        HistoryRef::Constructed("every edge of a code and a client"),
        |trace, _| {
            let mut observations = trace.observations().to_vec();
            observations.push(Observation {
                checkpoint: "panic".to_owned(),
                value: json!("attempt to add with overflow"),
            });
            Some(Trace::new(observations))
        },
    )
);
