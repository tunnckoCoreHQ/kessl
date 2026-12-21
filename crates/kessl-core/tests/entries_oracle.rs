//! This oracle owns the entries of a vault: what `Vault` gives for each call of a sequence by two
//! writers on one storage, from its writes, its reads, its deletes, its lists, and the codes of
//! its `totp` and `hotp` entries. It owns the entry code of `src/vault/layout.rs`, the codes and
//! the derived keys of `src/vault/uses.rs`, and the base64 form of bytes in `src/vault/utils.rs`.
//!
//! ```text
//! a.put(&Entry::new("s.com", "n", note, t))   // stored, and b.get gives it
//! b.put(&read_by_b_with_a_change)             // stored
//! a.put(&read_by_a_before_that)               // changed: a stale write loses, and b's write stays
//! vault.code("h.com", &id, t)                 // the RFC 4226 code of the stored counter, and the counter goes up by one
//! vault.code("t.com", &id, 59)                // "94287082" for the SHA-1 key of RFC 6238 with 8 digits
//! ```
//!
//! A writer read an entry, and another writer changed it since. What does the first writer's
//! write give? `changed`, and the change of the other writer stays. The same holds when the
//! other writer deleted the entry, and when a `hotp` code moved the counter on.
//!
//! Three parts decide each answer. The file of an entry is at the path of its site and its id,
//! and each write makes a new version of it. The copy is what a writer read last, with the
//! version it read. The secret of a `totp` or `hotp` entry gives a code by RFC 4226: HMAC over
//! the counter, or over the time step of RFC 6238, then the dynamic truncation.
//!
//! - Reads show the latest writes. For every sequence of writes and deletes by two writers,
//!   `get` gives the entry that the last write put at its site and id, `list(site)` gives
//!   exactly the stored entries of that site, `list_all` gives all of them, and a deleted or
//!   unknown id gets `not_found` (lat.md/storage.md, "The layout"). Two entries compare equal
//!   exactly when they hold the same id, site, name, times, and secret, whichever file each was
//!   read from (the doc comment of `PartialEq for Entry`).
//! - A stale write loses. A write of an entry read before another writer changed or deleted it
//!   gets `changed` and changes nothing, and a new entry at a path that holds a file gets
//!   `exists` (lat.md/storage.md, "Two writers").
//! - An entry counts only at its own path. A file copied to the folder of another site is no
//!   entry of that site: `get` of its path, the list of that site, and `list_all` fail while it
//!   is there (lat.md/storage.md, "An entry counts only at the path that its own site and id
//!   give").
//! - Codes. For every `totp` entry and time, `code` gives the RFC 6238 code of its key, digits,
//!   period, and algorithm, and a key in lowercase, in groups with spaces, or with padding gives
//!   the same code. For every `hotp` entry, each `code` gives the RFC 4226 code of the stored
//!   counter and stores the counter plus one, so the code of no counter comes twice; at the
//!   counter `u64::MAX` it gives `invalid_secret` and stores nothing. A secret with digits
//!   outside 6 to 8, a period of 0, or a key that is no base32 or holds no byte gets
//!   `invalid_secret`. A derived key has from 1 to 8160 bytes, and every other length gets
//!   `invalid_length` (docs/reference/kinds.md; RFC 4226; RFC 6238).
//! - No panic. For every call, every counter, and every time, the vault answers and does not
//!   panic.
//!
//! Decision by Charlike Mike Reagent (GitHub tunnckoCore), 2026-12-21: a list that meets a file
//! copied from another path fails, so the change of the storage shows; a `hotp` entry gives no
//! code once its counter is at `u64::MAX`; a derived key has from 1 to 8160 bytes; two entries
//! compare equal when they hold the same, whichever file each was read from.
//!
//! The model is a map of the stored entries by site and id, with a version for each file, the
//! copy that each writer read last, and the files copied into the folder of another site. It
//! computes each code from the key, the counter or the time, the digits, and the algorithm,
//! with HMAC and the truncation of RFC 4226, and never from the code of `kessl-core` or of
//! `totp-rs`. The histories are sequences of adds, reads, writes, deletes, lists, codes, derived
//! keys, and copied files by two writers on one storage: the memory of the process, or a local
//! folder. Keys are random bytes in base32, in uppercase, in lowercase, in groups with spaces,
//! or with padding. Counters and times reach 0 and the end of `u64`. Constructed histories send
//! the test vectors of RFC 4226 and RFC 6238 and every edge of two writers. The driver opens two
//! `Vault`s on one storage, keeps the entry that each writer read, and records each result,
//! with the entries of a list named by the order they were added. The check compares each result
//! under its law.
//!
//! The value of a derived key comes from HKDF, so this oracle checks only its length. The
//! storage never fails. A new server key is outside these laws, and so are the service keys.

use std::collections::BTreeMap;

use hmac::{Hmac, KeyInit, Mac};
use kessl_core::vault::{Algorithm, Entry, Error, KeyPair, Secret, Storage, Vault};
use orckales_core::proptest::prelude::*;
use orckales_core::serde_json::{Value, json};
use orckales_core::{
    Histories, HistoryRef, Law, Observation, Observer, Oracle, Property, Trace, Verdict, caught,
    differs, oracle_property, violation,
};

const READS: &str = "reads show the latest writes";
const STALE: &str = "a stale write loses";
const OWN_PATH: &str = "an entry counts only at its own path";
const CODES: &str = "codes";
const NO_PANIC: &str = "no panic";

const A_STALE_WRITE: &str = "a stale write";
const A_NEW_ENTRY_AT_A_USED_PATH: &str = "a new entry at a used path";
const A_WRITE_AFTER_A_DELETE: &str = "a write after a delete";
const A_COPIED_FILE: &str = "a file copied into another site";
const THE_END_OF_A_COUNTER: &str = "a hotp counter at the end of u64";
const A_KEY_IN_ANOTHER_FORM: &str = "a key in another form";
const A_LOCAL_FOLDER: &str = "a local folder";

const NOW: u64 = 1_766_188_800;
const MAX_DERIVED: usize = 8160;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Writer {
    A,
    B,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Alg {
    Sha1,
    Sha256,
    Sha512,
}

impl Alg {
    fn production(self) -> Algorithm {
        match self {
            Self::Sha1 => Algorithm::Sha1,
            Self::Sha256 => Algorithm::Sha256,
            Self::Sha512 => Algorithm::Sha512,
        }
    }
}

/// A secret of the model. A key is its text as the entry holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ModelSecret {
    Note(String),
    Totp {
        key: String,
        digits: u8,
        period: u64,
        alg: Alg,
    },
    Hotp {
        key: String,
        digits: u8,
        counter: u64,
        alg: Alg,
    },
    Seed([u8; 32]),
}

impl ModelSecret {
    fn production(&self) -> Secret {
        match self {
            Self::Note(text) => Secret::Note { text: text.clone() },
            Self::Totp {
                key,
                digits,
                period,
                alg,
            } => Secret::Totp {
                key: key.clone(),
                digits: *digits,
                period: *period,
                algorithm: alg.production(),
            },
            Self::Hotp {
                key,
                digits,
                counter,
                alg,
            } => Secret::Hotp {
                key: key.clone(),
                digits: *digits,
                counter: *counter,
                algorithm: alg.production(),
            },
            Self::Seed(seed) => Secret::Seed { seed: *seed },
        }
    }
}

/// A change that a writer makes to the entry it read.
#[derive(Clone, Debug)]
enum Change {
    Name(String),
    Secret(ModelSecret),
}

#[derive(Clone, Debug)]
enum Call {
    Add {
        writer: Writer,
        site: String,
        name: String,
        secret: ModelSecret,
    },
    /// A new entry with the site and the id of an entry that was added.
    AddAt {
        writer: Writer,
        entry: usize,
        secret: ModelSecret,
    },
    Read {
        writer: Writer,
        entry: usize,
    },
    /// A read of an id that no entry has: lowercase hex, or a text that is no hex.
    ReadUnknown {
        site: String,
        id: String,
    },
    Write {
        writer: Writer,
        entry: usize,
        change: Change,
    },
    Delete {
        writer: Writer,
        entry: usize,
    },
    List {
        entry: usize,
    },
    ListAll,
    Code {
        entry: usize,
        at: u64,
    },
    Derive {
        entry: usize,
        length: usize,
    },
    /// The file of one entry, copied into the folder of the site of another.
    Copy {
        from: usize,
        into: usize,
    },
    /// A read at the path of a copied file: the site of its new folder, and the id of its entry.
    ReadCopy {
        copy: usize,
    },
    /// A comparison of the copies that the two writers read of one entry, with `==`.
    Compare {
        entry: usize,
    },
}

#[derive(Clone, Debug)]
struct History {
    folder: bool,
    calls: Vec<Call>,
}

/// An entry of the model: what `Entry::new` made, by the order of the adds.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ModelEntry {
    site: String,
    name: String,
    secret: ModelSecret,
    created: u64,
    /// The time of the last write that a code made, or of the add.
    updated: u64,
}

/// What the model owes one call.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Owed {
    Ok,
    Entry {
        entry: usize,
        name: String,
        secret: Value,
    },
    Listed(Vec<(usize, String, Value)>),
    Code(String),
    DerivedLength(usize),
    Refused(&'static str),
    /// Whether the copies that the two writers read compare equal.
    Equal(bool),
    /// The call does nothing: a writer writes an entry that it never read, or a file is copied
    /// into the folder of its own site.
    Nothing,
}

fn secret_value(secret: &ModelSecret) -> Value {
    orckales_core::serde_json::to_value(secret.production()).unwrap()
}

// The codes of RFC 4226 and RFC 6238.

/// The bytes of a key in base32 (RFC 4648), as docs/reference/kinds.md reads it: in uppercase or
/// lowercase, with spaces and padding left out. `None` for a text that is no base32.
fn base32(key: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits = 0u64;
    let mut count = 0;
    let mut bytes = Vec::new();
    for character in key
        .chars()
        .filter(|character| !matches!(character, ' ' | '='))
    {
        let value = ALPHABET
            .iter()
            .position(|letter| char::from(*letter) == character.to_ascii_uppercase())?;
        bits = (bits << 5) | value as u64;
        count += 5;
        if count >= 8 {
            count -= 8;
            bytes.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }

    Some(bytes)
}

fn hmac(alg: Alg, key: &[u8], message: &[u8]) -> Vec<u8> {
    match alg {
        Alg::Sha1 => {
            let mut mac = Hmac::<sha1::Sha1>::new_from_slice(key).unwrap();
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
        Alg::Sha256 => {
            let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).unwrap();
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
        Alg::Sha512 => {
            let mut mac = Hmac::<sha2::Sha512>::new_from_slice(key).unwrap();
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

/// The code of RFC 4226 for a counter, or `None` for a secret that cannot give one.
fn hotp(key: &str, digits: u8, counter: u64, alg: Alg) -> Option<String> {
    if !(6..=8).contains(&digits) {
        return None;
    }
    let key = base32(key).filter(|key| !key.is_empty())?;
    let hash = hmac(alg, &key, &counter.to_be_bytes());
    let offset = usize::from(hash[hash.len() - 1] & 0x0f);
    let binary = (u32::from(hash[offset] & 0x7f) << 24)
        | (u32::from(hash[offset + 1]) << 16)
        | (u32::from(hash[offset + 2]) << 8)
        | u32::from(hash[offset + 3]);
    let code = u64::from(binary) % 10u64.pow(u32::from(digits));

    Some(format!("{code:0width$}", width = usize::from(digits)))
}

// The model.

/// The entry that an index names, among the entries added so far: the index modulo their count.
fn named(index: usize, count: usize) -> Option<usize> {
    (count > 0).then(|| index % count)
}

struct Model {
    entries: Vec<ModelEntry>,
    /// The stored version of each entry, or `None` when its path holds no file of it.
    stored: Vec<Option<u64>>,
    /// The copy that each writer read of each entry: the entry and the version.
    copies: BTreeMap<(usize, usize), (ModelEntry, u64)>,
    /// The sites whose folder holds a file copied from another path, with the index of the
    /// entry whose file it is.
    copied: Vec<(String, usize)>,
    next_version: u64,
}

impl Model {
    fn writer(writer: Writer) -> usize {
        match writer {
            Writer::A => 0,
            Writer::B => 1,
        }
    }

    fn store(&mut self, entry: usize) {
        self.next_version += 1;
        self.stored[entry] = Some(self.next_version);
    }

    fn entry_value(&self, entry: usize) -> Owed {
        let it = &self.entries[entry];
        Owed::Entry {
            entry,
            name: it.name.clone(),
            secret: secret_value(&it.secret),
        }
    }

    fn site_has_copy(&self, site: &str) -> bool {
        self.copied.iter().any(|(copied, _)| copied == site)
    }

    fn step(&mut self, call: &Call) -> Owed {
        let count = self.entries.len();
        match call {
            Call::Add {
                site, name, secret, ..
            } => {
                self.entries.push(ModelEntry {
                    site: site.clone(),
                    name: name.clone(),
                    secret: secret.clone(),
                    created: NOW,
                    updated: NOW,
                });
                self.stored.push(None);
                self.store(count);
                Owed::Ok
            }
            Call::AddAt { entry, secret, .. } => match named(*entry, count) {
                None => Owed::Nothing,
                Some(entry) if self.stored[entry].is_some() => Owed::Refused("exists"),
                Some(entry) => {
                    self.entries[entry].secret = secret.clone();
                    self.entries[entry].name = "n".to_owned();
                    self.entries[entry].created = NOW;
                    self.entries[entry].updated = NOW;
                    self.store(entry);
                    Owed::Ok
                }
            },
            Call::Read { writer, entry } => match named(*entry, count) {
                None => Owed::Nothing,
                Some(entry) => match self.stored[entry] {
                    Some(version) => {
                        self.copies.insert(
                            (Self::writer(*writer), entry),
                            (self.entries[entry].clone(), version),
                        );
                        self.entry_value(entry)
                    }
                    None => Owed::Refused("not_found"),
                },
            },
            Call::ReadUnknown { id, .. } => match !id.is_empty()
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                true => Owed::Refused("not_found"),
                false => Owed::Refused("invalid_id"),
            },
            Call::Write {
                writer,
                entry,
                change,
            } => {
                let Some(entry) = named(*entry, count) else {
                    return Owed::Nothing;
                };
                let Some((copy, version)) =
                    self.copies.get(&(Self::writer(*writer), entry)).cloned()
                else {
                    return Owed::Nothing;
                };
                match self.stored[entry] == Some(version) {
                    false => Owed::Refused("changed"),
                    true => {
                        let mut changed = copy;
                        match change {
                            Change::Name(name) => changed.name = name.clone(),
                            Change::Secret(secret) => changed.secret = secret.clone(),
                        }
                        self.entries[entry] = changed;
                        self.store(entry);
                        Owed::Ok
                    }
                }
            }
            Call::Delete { entry, .. } => match named(*entry, count) {
                None => Owed::Nothing,
                Some(entry) if self.stored[entry].is_some() => {
                    self.stored[entry] = None;
                    Owed::Ok
                }
                Some(_) => Owed::Refused("not_found"),
            },
            Call::List { entry } => match named(*entry, count) {
                None => Owed::Nothing,
                Some(entry) => {
                    let site = self.entries[entry].site.clone();
                    match self.site_has_copy(&site) {
                        true => Owed::Refused("invalid_file"),
                        false => Owed::Listed(self.listed(|it| it.site == site)),
                    }
                }
            },
            Call::ListAll => match self.copied.is_empty() {
                true => Owed::Listed(self.listed(|_| true)),
                false => Owed::Refused("invalid_file"),
            },
            Call::Code { entry, at } => match named(*entry, count) {
                None => Owed::Nothing,
                Some(entry) if self.stored[entry].is_none() => Owed::Refused("not_found"),
                Some(entry) => match self.entries[entry].secret.clone() {
                    ModelSecret::Totp {
                        key,
                        digits,
                        period,
                        alg,
                    } => {
                        let step = at.checked_div(period);
                        match step.and_then(|step| hotp(&key, digits, step, alg)) {
                            Some(code) => Owed::Code(code),
                            None => Owed::Refused("invalid_secret"),
                        }
                    }
                    ModelSecret::Hotp {
                        key,
                        digits,
                        counter,
                        alg,
                    } => {
                        if counter == u64::MAX {
                            return Owed::Refused("invalid_secret");
                        }
                        match hotp(&key, digits, counter, alg) {
                            Some(code) => {
                                self.entries[entry].secret = ModelSecret::Hotp {
                                    key,
                                    digits,
                                    counter: counter + 1,
                                    alg,
                                };
                                self.entries[entry].updated = *at;
                                self.store(entry);
                                Owed::Code(code)
                            }
                            None => Owed::Refused("invalid_secret"),
                        }
                    }
                    _ => Owed::Refused("wrong_kind"),
                },
            },
            Call::Derive { entry, length } => match named(*entry, count) {
                None => Owed::Nothing,
                Some(entry) if self.stored[entry].is_none() => Owed::Refused("not_found"),
                Some(entry) => match (&self.entries[entry].secret, *length) {
                    (ModelSecret::Seed(_), 1..=MAX_DERIVED) => Owed::DerivedLength(*length),
                    (ModelSecret::Seed(_), _) => Owed::Refused("invalid_length"),
                    _ => Owed::Refused("wrong_kind"),
                },
            },
            Call::Compare { entry } => match named(*entry, count) {
                None => Owed::Nothing,
                Some(entry) => match (self.copies.get(&(0, entry)), self.copies.get(&(1, entry))) {
                    (Some((a, _)), Some((b, _))) => Owed::Equal(a == b),
                    _ => Owed::Nothing,
                },
            },
            Call::ReadCopy { .. } => match self.copied.is_empty() {
                true => Owed::Nothing,
                false => Owed::Refused("invalid_file"),
            },
            Call::Copy { from, into } => match (named(*from, count), named(*into, count)) {
                (Some(from), Some(into))
                    if self.entries[from].site != self.entries[into].site
                        && self.stored[from].is_some() =>
                {
                    self.copied.push((self.entries[into].site.clone(), from));
                    Owed::Ok
                }
                _ => Owed::Nothing,
            },
        }
    }

    fn listed(&self, keep: impl Fn(&ModelEntry) -> bool) -> Vec<(usize, String, Value)> {
        (0..self.entries.len())
            .filter(|index| self.stored[*index].is_some() && keep(&self.entries[*index]))
            .map(|index| {
                (
                    index,
                    self.entries[index].name.clone(),
                    secret_value(&self.entries[index].secret),
                )
            })
            .collect()
    }
}

fn model(calls: &[Call]) -> Vec<Owed> {
    let mut model = Model {
        entries: Vec::new(),
        stored: Vec::new(),
        copies: BTreeMap::new(),
        copied: Vec::new(),
        next_version: 0,
    };

    calls.iter().map(|call| model.step(call)).collect()
}

/// The law of a call. A list that fails on a copied file answers to the law of the own path.
fn law_of(call: &Call, owed: &Owed) -> &'static str {
    if *owed == Owed::Refused("invalid_file") {
        return OWN_PATH;
    }
    match call {
        Call::Add { .. }
        | Call::Read { .. }
        | Call::ReadUnknown { .. }
        | Call::Delete { .. }
        | Call::ListAll
        | Call::List { .. }
        | Call::Compare { .. } => READS,
        Call::AddAt { .. } | Call::Write { .. } => STALE,
        Call::Copy { .. } | Call::ReadCopy { .. } => OWN_PATH,
        Call::Code { .. } | Call::Derive { .. } => CODES,
    }
}

fn owed_value(owed: &Owed) -> Value {
    match owed {
        Owed::Ok => json!("ok"),
        Owed::Entry {
            entry,
            name,
            secret,
        } => json!({"entry": entry, "name": name, "secret": secret}),
        Owed::Listed(listed) => json!(
            listed
                .iter()
                .map(
                    |(entry, name, secret)| json!({"entry": entry, "name": name, "secret": secret})
                )
                .collect::<Vec<_>>()
        ),
        Owed::Code(code) => json!({ "code": code }),
        Owed::DerivedLength(length) => json!({ "length": length }),
        Owed::Refused(code) => json!({ "error": code }),
        Owed::Equal(equal) => json!({ "equal": equal }),
        Owed::Nothing => json!("nothing"),
    }
}

fn code_of(error: &Error) -> String {
    match error {
        Error::NotFound => "not_found".to_owned(),
        Error::Exists => "exists".to_owned(),
        Error::Changed => "changed".to_owned(),
        Error::InvalidId => "invalid_id".to_owned(),
        Error::WrongKind => "wrong_kind".to_owned(),
        Error::InvalidSecret(_) => "invalid_secret".to_owned(),
        Error::InvalidLength => "invalid_length".to_owned(),
        Error::InvalidFile(_) => "invalid_file".to_owned(),
        other => format!("other: {other}"),
    }
}

// The driver.

/// Two vaults on one storage, the entries that were added, and the entry each writer read.
struct Machine {
    storage: Storage,
    vaults: [Vault; 2],
    /// The site, the id, and the file of each entry that was added.
    added: Vec<(String, String, String)>,
    read: BTreeMap<(usize, usize), Entry>,
    /// The site of the new folder and the id of each copied file.
    copies: Vec<(String, String)>,
}

impl Machine {
    async fn files(&self) -> Vec<String> {
        use futures_util::TryStreamExt;
        let prefix = object_store::path::Path::from("vault");
        let files: Vec<_> = self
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

    fn index_of(&self, id: &str) -> Option<usize> {
        self.added.iter().position(|(_, added, _)| added == id)
    }

    fn entry_value(&self, entry: &Entry) -> Value {
        json!({"entry": self.index_of(&entry.id), "name": entry.name, "secret": entry.secret})
    }

    fn result<T>(result: Result<T, Error>, ok: impl FnOnce(T) -> Value) -> Value {
        match result {
            Ok(value) => ok(value),
            Err(error) => json!({ "error": code_of(&error) }),
        }
    }

    async fn call(&mut self, call: &Call) -> Value {
        let count = self.added.len();
        let vault = |writer: &Writer| match writer {
            Writer::A => 0,
            Writer::B => 1,
        };
        match call {
            Call::Add {
                writer,
                site,
                name,
                secret,
            } => {
                let before = self.files().await;
                let entry = Entry::new(site, name, secret.production(), NOW);
                let result = self.vaults[vault(writer)].put(&entry).await;
                let file = self
                    .files()
                    .await
                    .into_iter()
                    .find(|file| !before.contains(file))
                    .unwrap_or_default();
                self.added.push((site.clone(), entry.id.clone(), file));
                Self::result(result, |()| json!("ok"))
            }
            Call::AddAt {
                writer,
                entry,
                secret,
            } => match named(*entry, count) {
                None => json!("nothing"),
                Some(index) => {
                    let (site, id, _) = self.added[index].clone();
                    let mut new = Entry::new(&site, "n", secret.production(), NOW);
                    new.id = id;
                    Self::result(self.vaults[vault(writer)].put(&new).await, |()| json!("ok"))
                }
            },
            Call::Read { writer, entry } => match named(*entry, count) {
                None => json!("nothing"),
                Some(index) => {
                    let (site, id, _) = self.added[index].clone();
                    match self.vaults[vault(writer)].get(&site, &id).await {
                        Ok(read) => {
                            let value = self.entry_value(&read);
                            self.read.insert((vault(writer), index), read);
                            value
                        }
                        Err(error) => json!({ "error": code_of(&error) }),
                    }
                }
            },
            Call::ReadUnknown { site, id } => {
                Self::result(self.vaults[0].get(site, id).await, |entry| {
                    self.entry_value(&entry)
                })
            }
            Call::Write {
                writer,
                entry,
                change,
            } => {
                let Some(index) = named(*entry, count) else {
                    return json!("nothing");
                };
                let Some(mut copy) = self.read.get(&(vault(writer), index)).cloned() else {
                    return json!("nothing");
                };
                match change {
                    Change::Name(name) => copy.name = name.clone(),
                    Change::Secret(secret) => copy.secret = secret.production(),
                }
                Self::result(self.vaults[vault(writer)].put(&copy).await, |()| {
                    json!("ok")
                })
            }
            Call::Delete { writer, entry } => match named(*entry, count) {
                None => json!("nothing"),
                Some(index) => {
                    let (site, id, _) = self.added[index].clone();
                    Self::result(self.vaults[vault(writer)].delete(&site, &id).await, |()| {
                        json!("ok")
                    })
                }
            },
            Call::List { entry } => match named(*entry, count) {
                None => json!("nothing"),
                Some(index) => {
                    let site = self.added[index].0.clone();
                    match self.vaults[0].list(&site).await {
                        Ok(entries) => self.listed(entries),
                        Err(error) => json!({ "error": code_of(&error) }),
                    }
                }
            },
            Call::ListAll => match self.vaults[1].list_all().await {
                Ok(entries) => self.listed(entries),
                Err(error) => json!({ "error": code_of(&error) }),
            },
            Call::Code { entry, at } => match named(*entry, count) {
                None => json!("nothing"),
                Some(index) => {
                    let (site, id, _) = self.added[index].clone();
                    Self::result(
                        self.vaults[0].code(&site, &id, *at).await,
                        |code| json!({ "code": code }),
                    )
                }
            },
            Call::Derive { entry, length } => match named(*entry, count) {
                None => json!("nothing"),
                Some(index) => {
                    let (site, id, _) = self.added[index].clone();
                    Self::result(
                        self.vaults[1]
                            .derive_key(&site, &id, "context", *length)
                            .await,
                        |key| json!({ "length": key.len() }),
                    )
                }
            },
            Call::Compare { entry } => match named(*entry, count) {
                None => json!("nothing"),
                Some(index) => match (self.read.get(&(0, index)), self.read.get(&(1, index))) {
                    (Some(a), Some(b)) => json!({ "equal": a == b }),
                    _ => json!("nothing"),
                },
            },
            Call::ReadCopy { copy } => match self.copies.is_empty() {
                true => json!("nothing"),
                false => {
                    let (site, id) = self.copies[copy % self.copies.len()].clone();
                    Self::result(self.vaults[0].get(&site, &id).await, |entry| {
                        self.entry_value(&entry)
                    })
                }
            },
            Call::Copy { from, into } => match (named(*from, count), named(*into, count)) {
                (Some(from), Some(into)) if self.added[from].0 != self.added[into].0 => {
                    use object_store::ObjectStoreExt;
                    let source = object_store::path::Path::from(self.added[from].2.as_str());
                    let Ok(bytes) = self.storage.get(&source).await else {
                        return json!("nothing");
                    };
                    let bytes = bytes.bytes().await.unwrap();
                    let folder = self.added[into].2.rsplit_once('/').unwrap().0.to_owned();
                    let name = self.added[from].2.rsplit_once('/').unwrap().1.to_owned();
                    let target = object_store::path::Path::from(format!("{folder}/{name}"));
                    self.storage.put(&target, bytes.into()).await.unwrap();
                    self.copies
                        .push((self.added[into].0.clone(), self.added[from].1.clone()));
                    json!("ok")
                }
                _ => json!("nothing"),
            },
        }
    }

    /// The entries of a list, by the order they were added.
    fn listed(&self, entries: Vec<Entry>) -> Value {
        let mut listed: Vec<Value> = entries
            .iter()
            .map(|entry| self.entry_value(entry))
            .collect();
        listed.sort_by_key(|entry| entry["entry"].as_u64());

        json!(listed)
    }
}

struct Entries;

impl Oracle for Entries {
    type History = History;
    type Expected = Vec<Owed>;

    fn model(&self, history: &History, _trace: &Trace) -> Vec<Owed> {
        model(&history.calls)
    }

    fn driver(&self, history: &History, observe: &mut Observer) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime on this thread");
        let folder = tempfile::TempDir::new().unwrap();
        let url = match history.folder {
            true => format!("file://{}", folder.path().display()),
            false => "memory:///".to_owned(),
        };
        let mut machine = runtime.block_on(async {
            let storage = kessl_core::vault::storage_from_url(&url, []).unwrap();
            let server_key = KeyPair::generate();
            let first = Vault::create(storage.clone(), &server_key, &KeyPair::generate())
                .await
                .unwrap();
            let second = Vault::open(storage.clone(), &server_key).await.unwrap();
            Machine {
                storage,
                vaults: [first, second],
                added: Vec::new(),
                read: BTreeMap::new(),
                copies: Vec::new(),
            }
        });

        for call in &history.calls {
            match caught(|| runtime.block_on(machine.call(call))) {
                Ok(result) => observe.observe("result", result),
                Err(panic) => {
                    observe.observe("panic", panic);
                    return;
                }
            }
        }
    }

    fn check(&self, history: &History, trace: &Trace, expected: &Vec<Owed>) -> Verdict {
        let mut verdict = differs("panic", NO_PANIC, trace.first("panic"), None::<&str>);
        let results = trace.at("result");

        for (index, (call, owed)) in history.calls.iter().zip(expected).enumerate() {
            let law = law_of(call, owed);
            let Some(result) = results.get(index).copied() else {
                return verdict.and(|| violation("result", law, "a call got no result"));
            };
            verdict = verdict.and(|| differs("result", law, result, owed_value(owed)));
        }

        verdict
    }

    fn reached(&self, history: &History, _trace: &Trace, expected: &Vec<Owed>) -> Vec<String> {
        let mut states = Vec::new();
        if history.folder {
            states.push(A_LOCAL_FOLDER);
        }
        let mut deleted = vec![false; history.calls.len()];
        let mut count = 0;
        for (call, owed) in history.calls.iter().zip(expected) {
            match (call, owed) {
                (Call::Add { .. }, _) => count += 1,
                (Call::Write { entry, .. }, Owed::Refused("changed")) => {
                    let entry = entry % count.max(1);
                    states.push(if deleted[entry] {
                        A_WRITE_AFTER_A_DELETE
                    } else {
                        A_STALE_WRITE
                    });
                }
                (Call::AddAt { .. }, Owed::Refused("exists")) => {
                    states.push(A_NEW_ENTRY_AT_A_USED_PATH)
                }
                (Call::Delete { entry, .. }, Owed::Ok) => deleted[entry % count.max(1)] = true,
                (Call::Copy { .. }, Owed::Ok) => states.push(A_COPIED_FILE),
                (Call::Code { .. }, Owed::Refused("invalid_secret")) => {}
                _ => {}
            }
            let secret = match call {
                Call::Add { secret, .. }
                | Call::AddAt { secret, .. }
                | Call::Write {
                    change: Change::Secret(secret),
                    ..
                } => Some(secret),
                _ => None,
            };
            if let Some(ModelSecret::Hotp { counter, .. }) = secret
                && *counter >= u64::MAX - 1
            {
                states.push(THE_END_OF_A_COUNTER);
            }
            if let Some(ModelSecret::Totp { key, .. } | ModelSecret::Hotp { key, .. }) = secret
                && key.chars().any(|character| {
                    character.is_ascii_lowercase() || matches!(character, ' ' | '=')
                })
            {
                states.push(A_KEY_IN_ANOTHER_FORM);
            }
        }
        states.sort_unstable();
        states.dedup();

        states.into_iter().map(str::to_owned).collect()
    }
}

// Grammar.

/// The text of a key in base32: random bytes, in uppercase, in lowercase, in groups of four with
/// spaces, or with padding to a multiple of eight.
fn key() -> impl Strategy<Value = String> {
    (prop::collection::vec(any::<u8>(), 10..40), 0u8..4).prop_map(|(bytes, form)| {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut text = String::new();
        let mut bits = 0u32;
        let mut count = 0;
        for byte in bytes {
            bits = (bits << 8) | u32::from(byte);
            count += 8;
            while count >= 5 {
                count -= 5;
                text.push(char::from(ALPHABET[((bits >> count) & 31) as usize]));
            }
            bits &= (1 << count) - 1;
        }
        if count > 0 {
            text.push(char::from(ALPHABET[((bits << (5 - count)) & 31) as usize]));
        }
        match form {
            0 => text,
            1 => text.to_lowercase(),
            2 => text
                .as_bytes()
                .chunks(4)
                .map(|chunk| std::str::from_utf8(chunk).unwrap())
                .collect::<Vec<_>>()
                .join(" "),
            _ => format!("{text}{}", "=".repeat((8 - text.len() % 8) % 8)),
        }
    })
}

fn alg() -> impl Strategy<Value = Alg> {
    prop_oneof![Just(Alg::Sha1), Just(Alg::Sha256), Just(Alg::Sha512)]
}

/// The digits of a code: 6 to 8 nine times in ten, else a number that is no length of a code.
fn digits() -> impl Strategy<Value = u8> {
    prop_oneof![9 => 6u8..=8, 1 => prop_oneof![0u8..6, 9u8..=255]]
}

/// A key that is no base32, or holds no byte.
fn bad_key() -> impl Strategy<Value = String> {
    prop_oneof!["[A-Z2-7]{0,8}[01890!@]", "[ =]{0,4}"]
}

fn secret() -> impl Strategy<Value = ModelSecret> {
    let counter = prop_oneof![8 => 0u64..1000, 1 => (u64::MAX - 3)..=u64::MAX, 1 => any::<u64>()];
    let period = prop_oneof![9 => 1u64..120, 1 => Just(0u64), 1 => any::<u64>()];
    let key_text = || prop_oneof![9 => key(), 1 => bad_key()];
    prop_oneof![
        2 => "\\PC{0,12}".prop_map(ModelSecret::Note),
        3 => (key_text(), digits(), period, alg()).prop_map(|(key, digits, period, alg)| ModelSecret::Totp { key, digits, period, alg }),
        3 => (key_text(), digits(), counter, alg()).prop_map(|(key, digits, counter, alg)| ModelSecret::Hotp { key, digits, counter, alg }),
        2 => any::<[u8; 32]>().prop_map(ModelSecret::Seed),
    ]
}

fn writer() -> impl Strategy<Value = Writer> {
    prop_oneof![Just(Writer::A), Just(Writer::B)]
}

fn site() -> impl Strategy<Value = String> {
    prop_oneof![
        prop::sample::select(&["a.com", "b.com", "c.com"][..]).prop_map(str::to_owned),
        "\\PC{1,8}"
    ]
}

fn call() -> impl Strategy<Value = Call> {
    let time =
        prop_oneof![8 => 0u64..3_000_000_000, 1 => (u64::MAX - 100)..=u64::MAX, 1 => any::<u64>()];
    let length = prop_oneof![4 => 1usize..64, 1 => Just(0usize), 1 => (MAX_DERIVED - 1)..=(MAX_DERIVED + 1), 1 => 8162usize..20_000];
    let change = prop_oneof![
        "\\PC{0,12}".prop_map(Change::Name),
        secret().prop_map(Change::Secret),
    ];
    prop_oneof![
        3 => (writer(), site(), "\\PC{0,10}", secret()).prop_map(|(writer, site, name, secret)| Call::Add { writer, site, name, secret }),
        1 => (writer(), any::<usize>(), secret()).prop_map(|(writer, entry, secret)| Call::AddAt { writer, entry, secret }),
        4 => (writer(), any::<usize>()).prop_map(|(writer, entry)| Call::Read { writer, entry }),
        1 => (site(), prop_oneof!["[0-9a-f]{1,32}", "\\PC{1,8}"]).prop_map(|(site, id)| Call::ReadUnknown { site, id }),
        4 => (writer(), any::<usize>(), change).prop_map(|(writer, entry, change)| Call::Write { writer, entry, change }),
        1 => (writer(), any::<usize>()).prop_map(|(writer, entry)| Call::Delete { writer, entry }),
        1 => any::<usize>().prop_map(|entry| Call::List { entry }),
        1 => Just(Call::ListAll),
        3 => (any::<usize>(), time).prop_map(|(entry, at)| Call::Code { entry, at }),
        1 => (any::<usize>(), length).prop_map(|(entry, length)| Call::Derive { entry, length }),
        1 => (any::<usize>(), any::<usize>()).prop_map(|(from, into)| Call::Copy { from, into }),
        1 => any::<usize>().prop_map(|copy| Call::ReadCopy { copy }),
        2 => any::<usize>().prop_map(|entry| Call::Compare { entry }),
    ]
}

fn history() -> impl Strategy<Value = History> {
    (
        prop_oneof![3 => Just(false), 1 => Just(true)],
        prop::collection::vec(call(), 1..16),
    )
        .prop_map(|(folder, calls)| History { folder, calls })
}

const KEY_SHA1: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const KEY_SHA256: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
const KEY_SHA512: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";

/// The base, then the vectors of RFC 4226 and RFC 6238, and every edge of two writers, of a
/// copied file, of the end of a counter, and of the length of a derived key.
fn every_edge(base: &History) -> History {
    let n = base
        .calls
        .iter()
        .filter(|call| matches!(call, Call::Add { .. }))
        .count();
    let mut calls = base.calls.clone();
    let add = |site: &str, secret: ModelSecret| Call::Add {
        writer: Writer::A,
        site: site.to_owned(),
        name: "n".to_owned(),
        secret,
    };
    let totp = |key: &str, alg| ModelSecret::Totp {
        key: key.to_owned(),
        digits: 8,
        period: 30,
        alg,
    };
    calls.extend([
        add("rfc6238.example", totp(KEY_SHA1, Alg::Sha1)),
        add("rfc6238.example", totp(KEY_SHA256, Alg::Sha256)),
        add(
            "rfc6238.example",
            totp(&KEY_SHA512.to_lowercase(), Alg::Sha512),
        ),
        add(
            "rfc4226.example",
            ModelSecret::Hotp {
                key: "gezd gnbv gy3t qojq gezd gnbv gy3t qojq".to_owned(),
                digits: 6,
                counter: 0,
                alg: Alg::Sha1,
            },
        ),
        add(
            "end.example",
            ModelSecret::Hotp {
                key: format!("{KEY_SHA1}===="),
                digits: 6,
                counter: u64::MAX - 1,
                alg: Alg::Sha1,
            },
        ),
        add("seed.example", ModelSecret::Seed([7; 32])),
        add("other.example", ModelSecret::Note("x".to_owned())),
    ]);
    for (entry, at) in [
        (n, 59),
        (n + 1, 59),
        (n + 2, 59),
        (n, 1_111_111_109),
        (n + 1, 20_000_000_000),
        (n + 2, 1_234_567_890),
    ] {
        calls.push(Call::Code { entry, at });
    }
    for _ in 0..10 {
        calls.push(Call::Code {
            entry: n + 3,
            at: 0,
        });
    }
    calls.extend([
        Call::Code {
            entry: n + 4,
            at: 0,
        },
        Call::Code {
            entry: n + 4,
            at: 0,
        },
        Call::Derive {
            entry: n + 5,
            length: 0,
        },
        Call::Derive {
            entry: n + 5,
            length: MAX_DERIVED,
        },
        Call::Derive {
            entry: n + 5,
            length: MAX_DERIVED + 1,
        },
        Call::Read {
            writer: Writer::A,
            entry: n + 6,
        },
        Call::Read {
            writer: Writer::B,
            entry: n + 6,
        },
        Call::Write {
            writer: Writer::B,
            entry: n + 6,
            change: Change::Name("b".to_owned()),
        },
        Call::Write {
            writer: Writer::A,
            entry: n + 6,
            change: Change::Name("a".to_owned()),
        },
        Call::AddAt {
            writer: Writer::B,
            entry: n + 6,
            secret: ModelSecret::Note("y".to_owned()),
        },
        Call::Read {
            writer: Writer::A,
            entry: n + 6,
        },
        Call::Delete {
            writer: Writer::B,
            entry: n + 6,
        },
        Call::Write {
            writer: Writer::A,
            entry: n + 6,
            change: Change::Name("c".to_owned()),
        },
        Call::List { entry: n },
        Call::Copy {
            from: n + 5,
            into: n + 6,
        },
        Call::ReadCopy { copy: 0 },
        Call::List { entry: n + 6 },
        Call::ListAll,
        Call::Read {
            writer: Writer::A,
            entry: n,
        },
        Call::Read {
            writer: Writer::B,
            entry: n,
        },
        Call::Compare { entry: n },
        Call::Read {
            writer: Writer::A,
            entry: n + 3,
        },
        Call::Code {
            entry: n + 3,
            at: 0,
        },
        Call::Read {
            writer: Writer::B,
            entry: n + 3,
        },
        Call::Compare { entry: n + 3 },
        Call::Read {
            writer: Writer::A,
            entry: n + 1,
        },
        Call::Read {
            writer: Writer::B,
            entry: n + 1,
        },
        Call::Write {
            writer: Writer::B,
            entry: n + 1,
            change: Change::Name("z".to_owned()),
        },
        Call::Read {
            writer: Writer::B,
            entry: n + 1,
        },
        Call::Compare { entry: n + 1 },
        Call::Read {
            writer: Writer::A,
            entry: n + 2,
        },
        Call::Read {
            writer: Writer::B,
            entry: n + 2,
        },
        Call::Write {
            writer: Writer::B,
            entry: n + 2,
            change: Change::Secret(ModelSecret::Note("s".to_owned())),
        },
        Call::Read {
            writer: Writer::B,
            entry: n + 2,
        },
        Call::Compare { entry: n + 2 },
    ]);

    History {
        folder: base.folder,
        calls,
    }
}

/// The number of calls that `every_edge` adds after the base.
const EDGE_CALLS: usize = 7 + 6 + 10 + 18 + 17;

fn with_result(trace: &Trace, index: usize, change: impl Fn(&mut Value)) -> Option<Trace> {
    let mut observations = trace.observations().to_vec();
    let slot = observations
        .iter_mut()
        .filter(|observation| observation.checkpoint == "result")
        .nth(index)?;
    change(&mut slot.value);

    Some(Trace::new(observations))
}

/// The position of the call of `every_edge` at this place after the base.
fn edge(history: &History, place: usize) -> usize {
    history.calls.len() - EDGE_CALLS + place
}

oracle_property!(
    entries,
    Property {
        id: "entries",
        law: Law {
            statement: "Reads show the latest writes: for every sequence of writes and deletes by two writers, get gives the entry that the last write put at its site and id, list(site) gives exactly the stored entries of that site, list_all gives all of them, and a deleted or unknown id gets not_found; two entries compare equal exactly when they hold the same id, site, name, times, and secret, whichever file each was read from. A stale write loses: a write of an entry read before another writer changed or deleted it gets changed and changes nothing, and a new entry at a path that holds a file gets exists. An entry counts only at its own path: a file copied to the folder of another site is no entry of that site, and get of its path, the list of that site, and list_all fail while it is there. Codes: code gives the RFC 6238 code of a totp entry and the RFC 4226 code of the stored counter of a hotp entry, and stores the counter plus one; at the counter u64::MAX a hotp entry gives invalid_secret and stores nothing; a key in lowercase, in groups with spaces, or with padding gives the same code; a secret with digits outside 6 to 8, a period of 0, or a key that is no base32 or holds no byte gets invalid_secret; a derived key has from 1 to 8160 bytes, and every other length gets invalid_length. No panic: the vault answers every call.",
            authority: "lat.md/storage.md, \"The layout\" and \"Two writers\"; docs/reference/kinds.md; RFC 4226; RFC 6238. Decision by Charlike Mike Reagent (GitHub tunnckoCore), 2026-12-21: a list that meets a file copied from another path fails; a hotp entry gives no code once its counter is at u64::MAX; a derived key has from 1 to 8160 bytes; two entries compare equal when they hold the same, whichever file each was read from.",
            limits: "The value of a derived key comes from HKDF, so only its length is checked. The storage never fails. A new server key and the service keys are outside these laws.",
        },
        owns: &[
            "src/vault/layout.rs#Entry",
            "src/vault/layout.rs#Vault::create",
            "src/vault/layout.rs#Vault::open",
            "src/vault/layout.rs#Vault::put",
            "src/vault/layout.rs#Vault::get",
            "src/vault/layout.rs#Vault::list",
            "src/vault/layout.rs#Vault::list_all",
            "src/vault/layout.rs#Vault::delete",
            "src/vault/layout.rs#Vault::read_all",
            "src/vault/layout.rs#Vault::read",
            "src/vault/layout.rs#Vault::open_at",
            "src/vault/layout.rs#Vault::entry_path",
            "src/vault/layout.rs#Vault::site_hash",
            "src/vault/layout.rs#write",
            "src/vault/uses.rs#Vault::code",
            "src/vault/uses.rs#Vault::derive_key",
            "src/vault/uses.rs#code_at",
            "src/vault/utils.rs#base64_bytes",
        ],
        oracle: Entries,
        histories: Histories::generated(history())
            .runs(40)
            .fixed_seeds(&[1, 2])
            .state(A_STALE_WRITE)
            .state(A_NEW_ENTRY_AT_A_USED_PATH)
            .state(A_WRITE_AFTER_A_DELETE)
            .state(A_COPIED_FILE)
            .state(THE_END_OF_A_COUNTER)
            .state(A_KEY_IN_ANOTHER_FORM)
            .state(A_LOCAL_FOLDER)
            .constructed(
                "every edge on the memory of the process",
                &[A_STALE_WRITE, A_NEW_ENTRY_AT_A_USED_PATH, A_WRITE_AFTER_A_DELETE, A_COPIED_FILE, THE_END_OF_A_COUNTER, A_KEY_IN_ANOTHER_FORM],
                |base| every_edge(&History { folder: false, ..base.clone() }),
            )
            .constructed(
                "every edge on a local folder",
                &[A_STALE_WRITE, A_NEW_ENTRY_AT_A_USED_PATH, A_WRITE_AFTER_A_DELETE, A_COPIED_FILE, THE_END_OF_A_COUNTER, A_KEY_IN_ANOTHER_FORM, A_LOCAL_FOLDER],
                |base| every_edge(&History { folder: true, ..base.clone() }),
            ),
        work: None,
    }
    .calibrate_trace(
        "two copies of one version compare unequal",
        READS,
        HistoryRef::Constructed("every edge on the memory of the process"),
        |trace, history| with_result(trace, edge(history, 43), |result| *result = json!({"equal": false})),
    )
    .calibrate_trace(
        "two copies with other names compare equal",
        READS,
        HistoryRef::Constructed("every edge on the memory of the process"),
        |trace, history| with_result(trace, edge(history, 52), |result| *result = json!({"equal": true})),
    )
    .calibrate_trace(
        "a read shows an older write",
        READS,
        HistoryRef::Constructed("every edge on the memory of the process"),
        |trace, history| {
            with_result(trace, edge(history, 33), |result| result["name"] = json!("n"))
        },
    )
    .calibrate_trace(
        "a stale write wins",
        STALE,
        HistoryRef::Constructed("every edge on the memory of the process"),
        |trace, history| with_result(trace, edge(history, 31), |result| *result = json!("ok")),
    )
    .calibrate_trace(
        "a list takes a copied file",
        OWN_PATH,
        HistoryRef::Constructed("every edge on the memory of the process"),
        |trace, history| with_result(trace, edge(history, 39), |result| *result = json!([])),
    )
    .calibrate_trace(
        "a hotp code wraps at the end of the counter",
        CODES,
        HistoryRef::Constructed("every edge on the memory of the process"),
        |trace, history| with_result(trace, edge(history, 24), |result| *result = json!({"code": "755224"})),
    )
    .calibrate_trace(
        "a derived key of 0 bytes is made",
        CODES,
        HistoryRef::Constructed("every edge on the memory of the process"),
        |trace, history| with_result(trace, edge(history, 25), |result| *result = json!({"length": 0})),
    )
    .calibrate_trace(
        "a code panics",
        NO_PANIC,
        HistoryRef::Constructed("every edge on the memory of the process"),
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
