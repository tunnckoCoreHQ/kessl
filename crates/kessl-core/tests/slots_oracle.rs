//! This oracle owns a new server key: what `replace_server_key` does to the slots of every file
//! of a vault, and what a vault, a fresh open, and a service key of each key can do after it. It
//! owns `replace_server_key`, its passes over the files, and the recipients of `meta.age` in
//! `src/vault/layout.rs`.
//!
//! ```text
//! replace_server_key(&storage, &old, &new)         // every file opens with new and recovery, none with old
//! old_vault.put(&entry)                            // no_slot, and no file changes
//! replace_server_key(&storage, &stranger, &new)    // no_slot, and the vault stays as it was
//! replace_server_key(&failing, &old, &first)       // stops: every file still opens with recovery
//! replace_server_key(&storage, &recovery, &second) // finishes: every file opens with second and recovery
//! ```
//!
//! A run of `rotate` stops after it wrote `meta.age` and half of the entries. Who can open what?
//! The recovery key opens every file, the new key of the stopped run opens `meta.age` and the
//! files it wrote, and the old key opens the rest. A run of `recover` then finishes the work.
//!
//! Three parts decide each answer. The slots of a file are the keys that open it: the server key
//! that `meta.age` names when the file was written, and the recovery key. `meta.age` names the
//! server key now, and a key opens the vault only while it has a slot in `meta.age`. A run writes
//! `meta.age` first and then every file that its new key does not open.
//!
//! - A new key takes the slot of the old one. For every vault and every opener with a slot, the
//!   server key or the recovery key, after `replace_server_key` every file of the vault opens
//!   with the new key and with the recovery key, and none with the old server key, and the vault
//!   opens with the new key (lat.md/storage.md, "A new server key"; ADR-0015).
//! - A key with no slot changes nothing. `replace_server_key` with a key that opens no slot gets
//!   `no_slot` and leaves every file as it was, and so does the recovery key as the new key,
//!   with `recovery_key_as_server_key` (lat.md/storage.md, "A key that opens `meta.age` is the
//!   server key or the recovery key").
//! - The old server changes nothing. After a new key, a vault opened with the old server key gets
//!   `no_slot` for each write, each delete, and each read of a file it does not open, and changes
//!   no file. A fresh open with the old key gets `no_slot`, and a service key made with it gets
//!   `no_service_key` (lat.md/storage.md, "The slots" and "The file of a service key").
//! - A run that stops halfway. For every number of writes after which the storage fails, every
//!   file still opens with the recovery key, `meta.age` names the new key once the run wrote it,
//!   and a second run with the recovery key finishes: every file opens with its new key and the
//!   recovery key (lat.md/storage.md, "A new server key").
//! - No panic. For every call, `replace_server_key` and the vault answer and do not panic.
//!
//! Decision by Charlike Mike Reagent (GitHub tunnckoCore), 2026-12-21: a read by a vault whose
//! key has no slot in the file gets `no_slot`, as a write and a delete do; the recovery key
//! cannot be the new server key; the cache of the recipients is a limit, because production
//! takes no test dependency to count its reads of `meta.age`.
//!
//! The model holds, for each file of the vault, the keys that open it, the key that `meta.age`
//! names, the keys whose vault the history opened, and the key that each service key holds. The
//! histories start with a vault of a few entries and go on with writes, reads, deletes, opens,
//! service keys, and new keys, each by the server key of a given age, the recovery key, or a
//! stranger. A new key is a fresh key, the recovery key, or the server key that `meta.age` names.
//! A stopped run happens on a storage that fails after a generated number of writes, and a run of
//! the recovery key with a fresh key follows it at once. A late write is an entry that a server
//! of the named key seals before a run with a fresh key, and that lands after the run wrote
//! `meta.age` and a generated number of entries: the last write of the old server. Each run gets
//! a storage that refuses to list the folder after 16 times, so a run that does not end gets an
//! error where `ok` is owed. The driver opens a vault for each key once it has a slot, and keeps
//! it, so a vault of an old key is one that was open before the new key. After each new key it
//! records how many files of the folder `vault` each key opens. The check compares each result
//! and each count under its law.
//!
//! The cache of the recipients lets a vault read `meta.age` again only when its tag changed. A
//! change that makes it read `meta.age` every time gives the same results, and only production
//! could count that work, so no law sees it. The storage fails only where a history stops a run
//! or a run lists the folder too often. A late write lands only while the run writes files: one
//! that lands after the last pass listed the folder keeps the slot of the old key, because no
//! pass follows it, and the docs leave it to the user, who stops the server first
//! (lat.md/storage.md, "The look does not close every gap").

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use futures_util::stream::BoxStream;
use futures_util::{StreamExt, TryStreamExt};
use kessl_core::vault::{
    Access, Entry, Error, KeyPair, Secret, Storage, Vault, replace_server_key,
};
use object_store::path::Path;
use object_store::{
    CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore,
    ObjectStoreExt, PutMultipartOptions, PutOptions, PutPayload, PutResult,
};
use orckales_core::proptest::prelude::*;
use orckales_core::serde_json::{Value, json};
use orckales_core::{
    Histories, HistoryRef, Law, Observation, Observer, Oracle, Property, Trace, Verdict, caught,
    differs, oracle_property, violation,
};

const NEW_KEY: &str = "a new key takes the slot of the old one";
const NO_SLOT: &str = "a key with no slot changes nothing";
const OLD_SERVER: &str = "the old server changes nothing";
const STOPPED: &str = "a run that stops halfway";
const NO_PANIC: &str = "no panic";

const A_NEW_KEY_BY_THE_RECOVERY_KEY: &str = "a new key by the recovery key";
const A_NEW_KEY_BY_A_STRANGER: &str = "a new key by a stranger";
const THE_RECOVERY_KEY_AS_THE_NEW_KEY: &str = "the recovery key as the new key";
const AN_OLD_VAULT_AFTER_A_NEW_KEY: &str = "a vault of an old key after a new key";
const A_STOPPED_RUN: &str = "a run that stopped halfway";
const A_SERVICE_KEY_OF_AN_OLD_KEY: &str = "a service key of an old key";
const A_LATE_WRITE: &str = "a write of the old server that lands during a run";

const NOW: u64 = 1_766_188_800;

/// The listings of the folder that a run may make. A run that ends makes one for each pass, and
/// a late write adds one pass.
const LISTS: usize = 16;

/// A key by its role: the server key of an age (0 is the first), the recovery key, or a stranger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyRef {
    Server(usize),
    Recovery,
    Stranger,
}

/// The new key of a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NewKey {
    Fresh,
    Recovery,
    /// The server key that `meta.age` names now.
    Current,
}

#[derive(Clone, Debug)]
enum Step {
    Put {
        key: KeyRef,
    },
    Get {
        key: KeyRef,
        entry: usize,
    },
    Delete {
        key: KeyRef,
        entry: usize,
    },
    Open {
        key: KeyRef,
    },
    Replace {
        opener: KeyRef,
        new: NewKey,
    },
    /// A run that stops after this many writes, then a run of the recovery key with a fresh key.
    StopThenRecover {
        opener: KeyRef,
        writes: usize,
    },
    /// A server of the key that `meta.age` names seals an entry, then a run with a fresh key
    /// starts, and the entry lands after the run wrote `meta.age` and this many entries.
    LateWrite {
        opener: KeyRef,
        entries: usize,
    },
    AddServiceKey {
        key: KeyRef,
    },
    UseServiceKey {
        service: usize,
    },
}

#[derive(Clone, Debug)]
struct History {
    entries: usize,
    steps: Vec<Step>,
}

/// A key of the model: a server key by the order it was made, the recovery key, or a stranger.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum KeyId {
    Server(usize),
    Recovery,
    Stranger,
}

/// The state of the vault in the model.
struct Model {
    /// The server keys made so far.
    servers: usize,
    /// The server key that `meta.age` names.
    named: KeyId,
    /// The keys that open each entry file, or `None` for an entry that was deleted.
    files: Vec<Option<BTreeSet<KeyId>>>,
    /// The keys whose vault the driver opened: each key that had a slot at some time.
    vaults: BTreeSet<KeyId>,
    /// The key that each service key holds.
    services: Vec<KeyId>,
}

impl Model {
    fn key(&self, key: KeyRef) -> KeyId {
        match key {
            KeyRef::Server(age) => KeyId::Server(age % self.servers),
            KeyRef::Recovery => KeyId::Recovery,
            KeyRef::Stranger => KeyId::Stranger,
        }
    }

    fn has_slot(&self, key: KeyId) -> bool {
        key == self.named || key == KeyId::Recovery
    }

    fn slots(&self) -> BTreeSet<KeyId> {
        BTreeSet::from([self.named, KeyId::Recovery])
    }

    fn entry(&self, entry: usize) -> Option<usize> {
        (!self.files.is_empty()).then(|| entry % self.files.len())
    }

    /// How many files of the folder `vault` each of these keys opens: `meta.age` and the stored
    /// entries.
    fn opens(meta: &BTreeSet<KeyId>, files: &[Option<BTreeSet<KeyId>>], keys: [KeyId; 3]) -> Value {
        let counts: Vec<usize> = keys
            .iter()
            .map(|key| {
                usize::from(meta.contains(key))
                    + files
                        .iter()
                        .flatten()
                        .filter(|file| file.contains(key))
                        .count()
            })
            .collect();
        json!(counts)
    }

    fn full_run(&mut self, new: KeyId) {
        self.named = new;
        let slots = self.slots();
        for file in self.files.iter_mut().flatten() {
            *file = slots.clone();
        }
        self.vaults.insert(new);
    }

    fn step(&mut self, step: &Step) -> Vec<(String, Value)> {
        let result = |value: Value| vec![("result".to_owned(), value)];
        let refused = |code: &str| result(json!({ "error": code }));
        match step {
            Step::Put { key } => {
                let key = self.key(*key);
                match self.vaults.contains(&key) && self.has_slot(key) {
                    true => {
                        self.files.push(Some(self.slots()));
                        result(json!("ok"))
                    }
                    false => refused("no_slot"),
                }
            }
            Step::Get { key, entry } => {
                let key = self.key(*key);
                let Some(entry) = self.entry(*entry) else {
                    return result(json!("nothing"));
                };
                match (&self.files[entry], self.vaults.contains(&key)) {
                    (_, false) => refused("no_slot"),
                    (None, true) => refused("not_found"),
                    (Some(file), true) if file.contains(&key) => result(json!("ok")),
                    (Some(_), true) => refused("no_slot"),
                }
            }
            Step::Delete { key, entry } => {
                let key = self.key(*key);
                let Some(entry) = self.entry(*entry) else {
                    return result(json!("nothing"));
                };
                if !self.vaults.contains(&key) || !self.has_slot(key) {
                    return refused("no_slot");
                }
                match &self.files[entry] {
                    None => refused("not_found"),
                    Some(file) if file.contains(&key) => {
                        self.files[entry] = None;
                        result(json!("ok"))
                    }
                    Some(_) => refused("no_slot"),
                }
            }
            Step::Open { key } => match self.has_slot(self.key(*key)) {
                true => result(json!("ok")),
                false => refused("no_slot"),
            },
            Step::Replace { opener, new } => {
                let opener = self.key(*opener);
                let before = self.named;
                let new = match new {
                    NewKey::Fresh => {
                        self.servers += 1;
                        KeyId::Server(self.servers - 1)
                    }
                    NewKey::Recovery => KeyId::Recovery,
                    NewKey::Current => self.named,
                };
                let outcome = match (self.has_slot(opener), new) {
                    (false, _) => json!({ "error": "no_slot" }),
                    (true, KeyId::Recovery) => json!({ "error": "recovery_key_as_server_key" }),
                    (true, new) => {
                        self.full_run(new);
                        json!("ok")
                    }
                };
                let keys = [before, self.named, KeyId::Recovery];
                vec![
                    ("result".to_owned(), outcome),
                    (
                        "opens".to_owned(),
                        Self::opens(&self.slots(), &self.files, keys),
                    ),
                ]
            }
            Step::StopThenRecover { opener, writes } => {
                let opener = self.key(*opener);
                let before = self.named;
                self.servers += 1;
                let first = KeyId::Server(self.servers - 1);
                let keys = [before, first, KeyId::Recovery];
                let stored = self.files.iter().flatten().count();
                let (first_result, after_stop) = match self.has_slot(opener) {
                    false => (
                        json!({ "error": "no_slot" }),
                        Self::opens(&self.slots(), &self.files, keys),
                    ),
                    // The run writes `meta.age` first, then every entry that the new key does not
                    // open; every entry opens with the slots of `meta.age`, so none opens with it.
                    true if *writes > stored => {
                        self.full_run(first);
                        (json!("ok"), Self::opens(&self.slots(), &self.files, keys))
                    }
                    true if *writes == 0 => (
                        json!({ "error": "stopped" }),
                        Self::opens(&self.slots(), &self.files, keys),
                    ),
                    true => {
                        let old = self.slots();
                        self.named = first;
                        self.vaults.insert(first);
                        let new = self.slots();
                        let mut files = self.files.clone();
                        let mut rewritten = 0;
                        for file in files.iter_mut().flatten() {
                            if rewritten < writes - 1 {
                                *file = new.clone();
                                rewritten += 1;
                            }
                        }
                        let counts = Self::opens(&new, &files, keys);
                        // Which entries the run wrote is the order of the storage, so the model
                        // keeps the counts, and the run of the recovery key makes every file the same.
                        for file in self.files.iter_mut().flatten() {
                            *file = old.clone();
                        }
                        (json!({ "error": "stopped" }), counts)
                    }
                };
                let before_second = self.named;
                self.servers += 1;
                let second = KeyId::Server(self.servers - 1);
                self.full_run(second);
                let keys = [before_second, second, KeyId::Recovery];
                vec![
                    ("result".to_owned(), first_result),
                    ("opens".to_owned(), after_stop),
                    ("result".to_owned(), json!("ok")),
                    (
                        "opens".to_owned(),
                        Self::opens(&self.slots(), &self.files, keys),
                    ),
                ]
            }
            Step::LateWrite { opener, .. } => {
                let opener = self.key(*opener);
                let before = self.named;
                // The entry is sealed for the slots before the run, and it is a file of the vault
                // by the time the run ends.
                self.files.push(Some(self.slots()));
                self.servers += 1;
                let new = KeyId::Server(self.servers - 1);
                let outcome = match self.has_slot(opener) {
                    true => {
                        self.full_run(new);
                        json!("ok")
                    }
                    false => json!({ "error": "no_slot" }),
                };
                let keys = [before, new, KeyId::Recovery];
                vec![
                    ("result".to_owned(), json!("ok")),
                    ("result".to_owned(), outcome),
                    (
                        "opens".to_owned(),
                        Self::opens(&self.slots(), &self.files, keys),
                    ),
                ]
            }
            Step::AddServiceKey { key } => {
                let key = self.key(*key);
                match self.vaults.contains(&key) && self.has_slot(key) {
                    true => {
                        self.services.push(key);
                        result(json!("ok"))
                    }
                    false => refused("no_slot"),
                }
            }
            Step::UseServiceKey { service } => match self.services.is_empty() {
                true => result(json!("nothing")),
                false => match self.has_slot(self.services[service % self.services.len()]) {
                    true => result(json!("ok")),
                    false => refused("no_service_key"),
                },
            },
        }
    }
}

/// Every observation that a history owes, with the law of each.
fn model(history: &History) -> Vec<(String, Value, &'static str)> {
    let mut model = Model {
        servers: 1,
        named: KeyId::Server(0),
        files: vec![Some(BTreeSet::from([KeyId::Server(0), KeyId::Recovery])); history.entries],
        vaults: BTreeSet::from([KeyId::Server(0), KeyId::Recovery]),
        services: Vec::new(),
    };
    let mut owed = Vec::new();
    for step in &history.steps {
        let law = law_of(step, &model);
        for (checkpoint, value) in model.step(step) {
            owed.push((checkpoint, value, law));
        }
    }

    owed
}

fn law_of(step: &Step, model: &Model) -> &'static str {
    match step {
        Step::Replace { opener, new } => match (model.has_slot(model.key(*opener)), new) {
            (true, NewKey::Fresh | NewKey::Current) => NEW_KEY,
            _ => NO_SLOT,
        },
        Step::LateWrite { opener, .. } => match model.has_slot(model.key(*opener)) {
            true => NEW_KEY,
            false => NO_SLOT,
        },
        Step::StopThenRecover { .. } => STOPPED,
        _ => OLD_SERVER,
    }
}

fn code_of(error: &Error) -> String {
    match error {
        Error::NoSlot => "no_slot".to_owned(),
        Error::NotFound => "not_found".to_owned(),
        Error::NoServiceKey => "no_service_key".to_owned(),
        Error::Storage(_) => "stopped".to_owned(),
        other if other.to_string().contains("recovery key") => {
            "recovery_key_as_server_key".to_owned()
        }
        other => format!("other: {other}"),
    }
}

// The driver.

/// The put of a late writer, held until a run lets it land.
type Held = Arc<Mutex<Option<(Path, PutPayload, PutOptions)>>>;

/// The storage of a run, or of a late writer. The storage of a run fails each write after a
/// number of them, as a machine that stops, and each listing after `LISTS`, so a run that does
/// not end gets an error. After its own write number `land_after` it lets the held put land. The
/// storage of a late writer holds its put instead of writing it.
#[derive(Debug)]
struct Watched {
    inner: Storage,
    writes_left: AtomicUsize,
    lists_left: AtomicUsize,
    holds: bool,
    held: Held,
    land_after: usize,
    writes: AtomicUsize,
}

impl Watched {
    fn run(inner: &Storage, writes: usize, held: &Held, land_after: usize) -> Storage {
        Arc::new(Self {
            inner: inner.clone(),
            writes_left: AtomicUsize::new(writes),
            lists_left: AtomicUsize::new(LISTS),
            holds: false,
            held: held.clone(),
            land_after,
            writes: AtomicUsize::new(0),
        })
    }

    fn late(inner: &Storage, held: &Held) -> Storage {
        Arc::new(Self {
            inner: inner.clone(),
            writes_left: AtomicUsize::new(usize::MAX),
            lists_left: AtomicUsize::new(usize::MAX),
            holds: true,
            held: held.clone(),
            land_after: 0,
            writes: AtomicUsize::new(0),
        })
    }
}

/// Writes the held put, if one waits.
async fn land(storage: &Storage, held: &Held) {
    let put = held.lock().unwrap().take();
    if let Some((location, payload, opts)) = put {
        storage.put_opts(&location, payload, opts).await.unwrap();
    }
}

fn failed(source: &'static str) -> object_store::Error {
    object_store::Error::Generic {
        store: "Watched",
        source: source.into(),
    }
}

fn take_one(left: &AtomicUsize) -> bool {
    left.try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
        left.checked_sub(1)
    })
    .is_ok()
}

impl std::fmt::Display for Watched {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "a storage that the driver watches")
    }
}

#[async_trait::async_trait]
impl ObjectStore for Watched {
    async fn put_opts(
        &self,
        location: &Path,
        payload: PutPayload,
        opts: PutOptions,
    ) -> object_store::Result<PutResult> {
        if self.holds {
            *self.held.lock().unwrap() = Some((location.clone(), payload, opts));
            return Ok(PutResult {
                e_tag: None,
                version: None,
                extensions: Default::default(),
            });
        }
        if !take_one(&self.writes_left) {
            return Err(failed("the machine stopped"));
        }
        let written = self.inner.put_opts(location, payload, opts).await;
        if self.writes.fetch_add(1, Ordering::SeqCst) + 1 == self.land_after {
            land(&self.inner, &self.held).await;
        }

        written
    }

    async fn put_multipart_opts(
        &self,
        location: &Path,
        opts: PutMultipartOptions,
    ) -> object_store::Result<Box<dyn MultipartUpload>> {
        self.inner.put_multipart_opts(location, opts).await
    }

    async fn get_opts(
        &self,
        location: &Path,
        options: GetOptions,
    ) -> object_store::Result<GetResult> {
        self.inner.get_opts(location, options).await
    }

    fn delete_stream(
        &self,
        locations: BoxStream<'static, object_store::Result<Path>>,
    ) -> BoxStream<'static, object_store::Result<Path>> {
        self.inner.delete_stream(locations)
    }

    fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
        match take_one(&self.lists_left) {
            true => self.inner.list(prefix),
            false => {
                futures_util::stream::once(async { Err(failed("the run does not end")) }).boxed()
            }
        }
    }

    async fn list_with_delimiter(&self, prefix: Option<&Path>) -> object_store::Result<ListResult> {
        self.inner.list_with_delimiter(prefix).await
    }

    async fn copy_opts(
        &self,
        from: &Path,
        to: &Path,
        options: CopyOptions,
    ) -> object_store::Result<()> {
        self.inner.copy_opts(from, to, options).await
    }
}

fn note(site: &str) -> Entry {
    Entry::new(
        site,
        "n",
        Secret::Note {
            text: "t".to_owned(),
        },
        NOW,
    )
}

struct Machine {
    storage: Storage,
    servers: Vec<KeyPair>,
    recovery: KeyPair,
    stranger: KeyPair,
    /// The vault of each key that had a slot, by its key.
    vaults: BTreeMap<KeyId, Vault>,
    /// The site and the id of each entry, by the order it was written.
    entries: Vec<(String, String)>,
    services: Vec<KeyPair>,
    /// The server key that `meta.age` names.
    named: KeyId,
}

impl Machine {
    fn id(&self, key: KeyRef) -> KeyId {
        match key {
            KeyRef::Server(age) => KeyId::Server(age % self.servers.len()),
            KeyRef::Recovery => KeyId::Recovery,
            KeyRef::Stranger => KeyId::Stranger,
        }
    }

    fn pair(&self, key: KeyId) -> &KeyPair {
        match key {
            KeyId::Server(age) => &self.servers[age],
            KeyId::Recovery => &self.recovery,
            KeyId::Stranger => &self.stranger,
        }
    }

    /// Opens and keeps the vault of a key that has a slot now.
    async fn keep_vault(&mut self, key: KeyId) {
        if let Ok(vault) = Vault::open(self.storage.clone(), self.pair(key)).await {
            self.vaults.insert(key, vault);
        }
    }

    async fn listed(&self) -> Vec<ObjectMeta> {
        self.storage
            .list(Some(&Path::from("vault")))
            .try_collect()
            .await
            .unwrap()
    }

    /// How many files of the folder `vault` are entries: every file but `meta.age`.
    async fn stored(&self) -> usize {
        self.listed().await.len() - 1
    }

    /// How many files of the folder `vault` each key opens, in the order of the model.
    async fn opens(&self, keys: [KeyId; 3]) -> Value {
        let listed = self.listed().await;
        let mut files = Vec::new();
        for file in listed {
            files.push(
                self.storage
                    .get(&file.location)
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap()
                    .to_vec(),
            );
        }
        let keys = keys.iter().map(|key| self.pair(*key));
        let counts: Vec<usize> = keys
            .map(|key| {
                let identity: age::pq::Identity = key.to_text().parse().unwrap();
                files
                    .iter()
                    .filter(|file| age::decrypt(&identity, file).is_ok())
                    .count()
            })
            .collect();

        json!(counts)
    }

    fn result<T>(result: Result<T, Error>) -> Value {
        match result {
            Ok(_) => json!("ok"),
            Err(error) => json!({ "error": code_of(&error) }),
        }
    }

    /// Runs `replace_server_key`. A fresh key is a server key of the next age, and it is the
    /// named key once the vault opens with it, which it does once the run wrote `meta.age`.
    async fn replace(
        &mut self,
        storage: &Storage,
        opener: KeyId,
        new: KeyPair,
        fresh: bool,
    ) -> Value {
        let result = replace_server_key(storage, self.pair(opener), &new).await;
        let id = match fresh {
            true => {
                self.servers.push(new);
                KeyId::Server(self.servers.len() - 1)
            }
            false => self.named,
        };
        if fresh
            && Vault::<Secret>::open(self.storage.clone(), self.pair(id))
                .await
                .is_ok()
        {
            self.named = id;
            self.keep_vault(id).await;
        }
        Self::result(result)
    }

    async fn step(&mut self, step: &Step, observe: &mut Observer) {
        match step {
            Step::Put { key } => {
                let site = format!("site{}.example", self.entries.len());
                let entry = note(&site);
                let result = match self.vaults.get(&self.id(*key)) {
                    Some(vault) => vault.put(&entry).await,
                    None => Err(Error::NoSlot),
                };
                if result.is_ok() {
                    self.entries.push((site, entry.id));
                }
                observe.observe("result", Self::result(result));
            }
            Step::Get { key, entry } | Step::Delete { key, entry } => {
                if self.entries.is_empty() {
                    return observe.observe("result", json!("nothing"));
                }
                let (site, id) = self.entries[entry % self.entries.len()].clone();
                let result = match (self.vaults.get(&self.id(*key)), step) {
                    (None, _) => Err(Error::NoSlot),
                    (Some(vault), Step::Get { .. }) => vault.get(&site, &id).await.map(drop),
                    (Some(vault), _) => vault.delete(&site, &id).await,
                };
                observe.observe("result", Self::result(result));
            }
            Step::Open { key } => {
                let result =
                    Vault::<Secret>::open(self.storage.clone(), self.pair(self.id(*key))).await;
                observe.observe("result", Self::result(result));
            }
            Step::Replace { opener, new } => {
                let fresh = *new == NewKey::Fresh;
                let new = match new {
                    NewKey::Fresh => KeyPair::generate(),
                    NewKey::Recovery => KeyPair::from_text(&self.recovery.to_text()).unwrap(),
                    NewKey::Current => {
                        KeyPair::from_text(&self.pair(self.named).to_text()).unwrap()
                    }
                };
                let storage = Watched::run(&self.storage, usize::MAX, &Held::default(), 0);
                let before = self.named;
                let result = self.replace(&storage, self.id(*opener), new, fresh).await;
                observe.observe("result", result);
                observe.observe(
                    "opens",
                    self.opens([before, self.named, KeyId::Recovery]).await,
                );
            }
            Step::StopThenRecover { opener, writes } => {
                let stopping = Watched::run(&self.storage, *writes, &Held::default(), 0);
                let before = self.named;
                let result = self
                    .replace(&stopping, self.id(*opener), KeyPair::generate(), true)
                    .await;
                let first = KeyId::Server(self.servers.len() - 1);
                observe.observe("result", result);
                observe.observe("opens", self.opens([before, first, KeyId::Recovery]).await);
                let storage = Watched::run(&self.storage, usize::MAX, &Held::default(), 0);
                let before = self.named;
                let result = self
                    .replace(&storage, KeyId::Recovery, KeyPair::generate(), true)
                    .await;
                let second = KeyId::Server(self.servers.len() - 1);
                observe.observe("result", result);
                observe.observe("opens", self.opens([before, second, KeyId::Recovery]).await);
            }
            Step::LateWrite { opener, entries } => {
                let before = self.named;
                let held = Held::default();
                let late: Vault =
                    Vault::open(Watched::late(&self.storage, &held), self.pair(before))
                        .await
                        .unwrap();
                let site = format!("site{}.example", self.entries.len());
                let entry = note(&site);
                let result = late.put(&entry).await;
                if result.is_ok() {
                    self.entries.push((site, entry.id));
                }
                observe.observe("result", Self::result(result));
                // The run writes `meta.age`, then each stored entry, so the entry lands within the
                // writes of the run.
                let land_after = 1 + (*entries).min(self.stored().await);
                let storage = Watched::run(&self.storage, usize::MAX, &held, land_after);
                let result = self
                    .replace(&storage, self.id(*opener), KeyPair::generate(), true)
                    .await;
                land(&self.storage, &held).await;
                let new = KeyId::Server(self.servers.len() - 1);
                observe.observe("result", result);
                observe.observe("opens", self.opens([before, new, KeyId::Recovery]).await);
            }
            Step::AddServiceKey { key } => {
                let name = format!("agent{}", self.services.len());
                let result = match self.vaults.get(&self.id(*key)) {
                    Some(vault) => vault
                        .add_service_key(&name, Access::Read, NOW)
                        .await
                        .map(|(_, key)| key),
                    None => Err(Error::NoSlot),
                };
                match result {
                    Ok(service) => {
                        self.services.push(service);
                        observe.observe("result", json!("ok"));
                    }
                    Err(error) => observe.observe("result", json!({ "error": code_of(&error) })),
                }
            }
            Step::UseServiceKey { service } => {
                if self.services.is_empty() {
                    return observe.observe("result", json!("nothing"));
                }
                let key = &self.services[service % self.services.len()];
                let result =
                    Vault::<Secret>::open_with_service_key(self.storage.clone(), key).await;
                observe.observe("result", Self::result(result.map(drop)));
            }
        }
    }
}

struct Slots;

impl Oracle for Slots {
    type History = History;
    type Expected = Vec<(String, Value, &'static str)>;

    fn model(&self, history: &History, _trace: &Trace) -> Self::Expected {
        model(history)
    }

    fn driver(&self, history: &History, observe: &mut Observer) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime on this thread");
        let mut machine = runtime.block_on(async {
            let storage = kessl_core::vault::storage_from_url("memory:///", []).unwrap();
            let (server, recovery, stranger) = (
                KeyPair::generate(),
                KeyPair::generate(),
                KeyPair::generate(),
            );
            let first: Vault = Vault::create(storage.clone(), &server, &recovery)
                .await
                .unwrap();
            let by_recovery: Vault = Vault::open(storage.clone(), &recovery).await.unwrap();
            let mut entries = Vec::new();
            for index in 0..history.entries {
                let site = format!("start{index}.example");
                let entry = note(&site);
                first.put(&entry).await.unwrap();
                entries.push((site, entry.id));
            }
            let vaults =
                BTreeMap::from([(KeyId::Server(0), first), (KeyId::Recovery, by_recovery)]);
            Machine {
                storage,
                servers: vec![server],
                recovery,
                stranger,
                vaults,
                entries,
                services: Vec::new(),
                named: KeyId::Server(0),
            }
        });

        for step in &history.steps {
            if let Err(panic) = caught(|| runtime.block_on(machine.step(step, observe))) {
                observe.observe("panic", panic);
                return;
            }
        }
    }

    fn check(&self, _history: &History, trace: &Trace, expected: &Self::Expected) -> Verdict {
        let mut verdict = differs("panic", NO_PANIC, trace.first("panic"), None::<&str>);
        let observed: Vec<&Observation> = trace
            .observations()
            .iter()
            .filter(|observation| {
                observation.checkpoint != "panic" && observation.checkpoint != orckales_core::REACH
            })
            .collect();

        for (index, (checkpoint, value, law)) in expected.iter().enumerate() {
            let Some(seen) = observed.get(index) else {
                return verdict.and(|| violation(checkpoint, law, "a step gave no observation"));
            };
            verdict = verdict.and(|| {
                differs(checkpoint, law, &seen.checkpoint, checkpoint)
                    .and(|| differs(checkpoint, law, &seen.value, value))
            });
        }

        verdict
    }

    fn reached(
        &self,
        history: &History,
        _trace: &Trace,
        _expected: &Self::Expected,
    ) -> Vec<String> {
        let mut states = Vec::new();
        let mut replaced = false;
        for step in &history.steps {
            match step {
                Step::Replace {
                    opener: KeyRef::Recovery,
                    new: NewKey::Fresh,
                } => {
                    states.push(A_NEW_KEY_BY_THE_RECOVERY_KEY);
                    replaced = true;
                }
                Step::Replace {
                    opener: KeyRef::Stranger,
                    ..
                } => states.push(A_NEW_KEY_BY_A_STRANGER),
                Step::Replace {
                    new: NewKey::Recovery,
                    ..
                } => states.push(THE_RECOVERY_KEY_AS_THE_NEW_KEY),
                Step::Replace {
                    new: NewKey::Fresh, ..
                } => replaced = true,
                Step::StopThenRecover { writes, .. } if *writes > 0 => {
                    states.push(A_STOPPED_RUN);
                    replaced = true;
                }
                Step::StopThenRecover { .. } => replaced = true,
                Step::LateWrite { entries, .. } => {
                    if *entries > 0 {
                        states.push(A_LATE_WRITE);
                    }
                    replaced = true;
                }
                Step::Put {
                    key: KeyRef::Server(0),
                }
                | Step::Delete {
                    key: KeyRef::Server(0),
                    ..
                }
                | Step::Get {
                    key: KeyRef::Server(0),
                    ..
                } if replaced => {
                    states.push(AN_OLD_VAULT_AFTER_A_NEW_KEY);
                }
                Step::UseServiceKey { .. } if replaced => states.push(A_SERVICE_KEY_OF_AN_OLD_KEY),
                _ => {}
            }
        }
        states.sort_unstable();
        states.dedup();

        states.into_iter().map(str::to_owned).collect()
    }
}

// Grammar.

fn key_ref() -> impl Strategy<Value = KeyRef> {
    prop_oneof![6 => (0usize..4).prop_map(KeyRef::Server), 2 => Just(KeyRef::Recovery), 1 => Just(KeyRef::Stranger)]
}

fn step() -> impl Strategy<Value = Step> {
    let new = prop_oneof![6 => Just(NewKey::Fresh), 1 => Just(NewKey::Recovery), 1 => Just(NewKey::Current)];
    prop_oneof![
        3 => key_ref().prop_map(|key| Step::Put { key }),
        2 => (key_ref(), any::<usize>()).prop_map(|(key, entry)| Step::Get { key, entry }),
        1 => (key_ref(), any::<usize>()).prop_map(|(key, entry)| Step::Delete { key, entry }),
        1 => key_ref().prop_map(|key| Step::Open { key }),
        3 => (key_ref(), new).prop_map(|(opener, new)| Step::Replace { opener, new }),
        1 => (key_ref(), 0usize..8).prop_map(|(opener, writes)| Step::StopThenRecover { opener, writes }),
        1 => (key_ref(), 0usize..4).prop_map(|(opener, entries)| Step::LateWrite { opener, entries }),
        1 => key_ref().prop_map(|key| Step::AddServiceKey { key }),
        1 => any::<usize>().prop_map(|service| Step::UseServiceKey { service }),
    ]
}

fn history() -> impl Strategy<Value = History> {
    (0usize..4, prop::collection::vec(step(), 1..10))
        .prop_map(|(entries, steps)| History { entries, steps })
}

/// The base, then a service key and a new key by the old key, the work of the old vault, a
/// stranger, the recovery key as the new key, a new key by the recovery key, a run that stops
/// after one and after two writes, and a write of the old server that lands during a run.
fn every_edge(base: &History) -> History {
    let mut steps = vec![
        Step::Put {
            key: KeyRef::Server(0),
        },
        Step::Put {
            key: KeyRef::Server(0),
        },
        Step::AddServiceKey {
            key: KeyRef::Server(0),
        },
    ];
    steps.extend(
        base.steps
            .iter()
            .filter(|step| {
                matches!(
                    step,
                    Step::Put { .. } | Step::Get { .. } | Step::Open { .. }
                )
            })
            .cloned(),
    );
    steps.extend([
        Step::Replace {
            opener: KeyRef::Server(0),
            new: NewKey::Fresh,
        },
        Step::Put {
            key: KeyRef::Server(0),
        },
        Step::Get {
            key: KeyRef::Server(0),
            entry: 0,
        },
        Step::Delete {
            key: KeyRef::Server(0),
            entry: 0,
        },
        Step::Open {
            key: KeyRef::Server(0),
        },
        Step::UseServiceKey { service: 0 },
        Step::Replace {
            opener: KeyRef::Stranger,
            new: NewKey::Fresh,
        },
        Step::Replace {
            opener: KeyRef::Recovery,
            new: NewKey::Recovery,
        },
        Step::Replace {
            opener: KeyRef::Recovery,
            new: NewKey::Fresh,
        },
        Step::StopThenRecover {
            opener: KeyRef::Recovery,
            writes: 1,
        },
        Step::StopThenRecover {
            opener: KeyRef::Recovery,
            writes: 2,
        },
        Step::LateWrite {
            opener: KeyRef::Recovery,
            entries: 1,
        },
    ]);

    History {
        entries: base.entries.max(2),
        steps,
    }
}

/// A copy of the clean trace with the observation at this index of the kept ones changed.
fn with_observation(trace: &Trace, nth: usize, change: impl Fn(&mut Value)) -> Option<Trace> {
    let mut observations = trace.observations().to_vec();
    let slot = observations
        .iter_mut()
        .filter(|observation| observation.checkpoint != orckales_core::REACH)
        .nth(nth)?;
    change(&mut slot.value);

    Some(Trace::new(observations))
}

/// The index of the first owed observation of the step at `place` from the end of the steps.
fn owed_index(history: &History, from_end: usize) -> usize {
    let owed = model(&History {
        entries: history.entries,
        steps: history.steps[..history.steps.len() - from_end].to_vec(),
    });
    owed.len()
}

oracle_property!(
    slots,
    Property {
        id: "slots",
        law: Law {
            statement: "A new key takes the slot of the old one: for every vault and every opener with a slot, after replace_server_key every file of the vault opens with the new key and with the recovery key, and none with the old server key, and the vault opens with the new key. A key with no slot changes nothing: replace_server_key with a key that opens no slot gets no_slot and leaves every file as it was, and so does the recovery key as the new key. The old server changes nothing: after a new key, a vault opened with the old server key gets no_slot for each write, each delete, and each read of a file it does not open, a fresh open with the old key gets no_slot, and a service key made with it gets no_service_key. A run that stops halfway: for every number of writes after which the storage fails, every file still opens with the recovery key, meta.age names the new key once the run wrote it, and a second run with the recovery key finishes. No panic: replace_server_key and the vault answer every call.",
            authority: "lat.md/storage.md, \"The slots\", \"The file of a service key\", and \"A new server key\"; lat.md/adr/0015-a-server-gets-a-new-server-key-in-the-slot-of-the-old-one.md. Decision by Charlike Mike Reagent (GitHub tunnckoCore), 2026-12-21: a read by a vault whose key has no slot in the file gets no_slot; the recovery key cannot be the new server key; the cache of the recipients is a limit.",
            limits: "The cache of the recipients makes no difference that a law sees, only work that production does not count. The storage fails only where a history stops a run or a run lists the folder more than 16 times. A late write of the old server lands only while the run writes files; one that lands after the last pass listed the folder keeps the slot of the old key, and lat.md/storage.md leaves it to the user, who stops the server first.",
        },
        owns: &[
            "src/vault/layout.rs#replace_server_key",
            "src/vault/layout.rs#write_files_again",
            "src/vault/layout.rs#seal_again",
            "src/vault/layout.rs#opens",
            "src/vault/layout.rs#read_meta",
            "src/vault/layout.rs#Recipients::parse",
            "src/vault/layout.rs#Vault::recipients",
        ],
        oracle: Slots,
        histories: Histories::generated(history())
            .runs(25)
            .fixed_seeds(&[1, 2])
            .state(A_NEW_KEY_BY_THE_RECOVERY_KEY)
            .state(A_NEW_KEY_BY_A_STRANGER)
            .state(THE_RECOVERY_KEY_AS_THE_NEW_KEY)
            .state(AN_OLD_VAULT_AFTER_A_NEW_KEY)
            .state(A_STOPPED_RUN)
            .state(A_SERVICE_KEY_OF_AN_OLD_KEY)
            .state(A_LATE_WRITE)
            .constructed(
                "every edge of a new key",
                &[A_NEW_KEY_BY_THE_RECOVERY_KEY, A_NEW_KEY_BY_A_STRANGER, THE_RECOVERY_KEY_AS_THE_NEW_KEY, AN_OLD_VAULT_AFTER_A_NEW_KEY, A_STOPPED_RUN, A_SERVICE_KEY_OF_AN_OLD_KEY, A_LATE_WRITE],
                every_edge,
            ),
        work: None,
    }
    .calibrate_trace(
        "the old key still opens a file after a new key",
        NEW_KEY,
        HistoryRef::Constructed("every edge of a new key"),
        |trace, history| {
            let index = owed_index(history, 12) + 1;
            with_observation(trace, index, |counts| counts[0] = json!(1))
        },
    )
    .calibrate_trace(
        "a write of the old server during a run keeps the slot of the old key",
        NEW_KEY,
        HistoryRef::Constructed("every edge of a new key"),
        |trace, history| {
            let index = owed_index(history, 1) + 2;
            with_observation(trace, index, |counts| counts[0] = json!(1))
        },
    )
    .calibrate_trace(
        "the old vault writes after a new key",
        OLD_SERVER,
        HistoryRef::Constructed("every edge of a new key"),
        |trace, history| with_observation(trace, owed_index(history, 11), |result| *result = json!("ok")),
    )
    .calibrate_trace(
        "the recovery key becomes the server key",
        NO_SLOT,
        HistoryRef::Constructed("every edge of a new key"),
        |trace, history| with_observation(trace, owed_index(history, 5), |result| *result = json!("ok")),
    )
    .calibrate_trace(
        "a stopped run leaves a file that the recovery key does not open",
        STOPPED,
        HistoryRef::Constructed("every edge of a new key"),
        |trace, history| {
            let index = owed_index(history, 3) + 1;
            with_observation(trace, index, |counts| {
                let recovery = counts.as_array().unwrap().len() - 1;
                counts[recovery] = json!(0);
            })
        },
    )
    .calibrate_trace(
        "a new key panics",
        NO_PANIC,
        HistoryRef::Constructed("every edge of a new key"),
        |trace, _| {
            let mut observations = trace.observations().to_vec();
            observations.push(Observation {
                checkpoint: "panic".to_owned(),
                value: json!("the machine panicked"),
            });
            Some(Trace::new(observations))
        },
    )
);
