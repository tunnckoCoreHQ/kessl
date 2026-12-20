//! The paired clients of a server: the list in the storage, the pairing codes, and the tokens.
//!
//! Each client is one plain JSON file beside the vault, so a locked server knows its clients, and
//! every host keeps the same list. A file holds the token or the pairing code only as a hash.

use std::sync::Arc;

use futures_util::TryStreamExt;
use kessl_core::vault::Storage;
use object_store::path::Path;
use object_store::{ObjectMeta, ObjectStoreExt, PutMode, UpdateVersion};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::Clock;
use crate::server::Error;

const VERSION: u32 = 1;
const FOLDER: &str = "clients";
const FILE_ENDING: &str = ".json";

/// The seconds that a pairing code works.
const CODE_LASTS: u64 = 10 * 60;

/// The hex characters of the id of a client. A token and a pairing code start with the id.
const ID_LENGTH: usize = 16;
const CODE_BYTES: usize = 16;
const TOKEN_BYTES: usize = 32;

const MAX_NAME_LENGTH: usize = 64;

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

/// A client as the server lists it: without its token and without its pairing code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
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

/// A pairing code, and the client that it pairs.
#[derive(Serialize)]
pub struct PairingCode {
    #[serde(flatten)]
    pub client: Client,
    pub code: String,
}

/// What pairing gives to a new client: its token, which the server does not keep.
#[derive(Serialize)]
pub struct Paired {
    #[serde(flatten)]
    pub client: Client,
    pub token: String,
}

/// One client, and its file. The name of the file gives the id.
#[derive(Serialize, Deserialize)]
struct Record {
    version: u32,
    #[serde(skip)]
    id: String,
    name: String,
    access: ClientAccess,
    #[serde(flatten)]
    state: State,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum State {
    /// The client has a pairing code and did not send it yet.
    Waiting {
        code_hash: String,
        expires: u64,
    },
    Paired {
        token_hash: String,
        paired: u64,
    },
}

impl Record {
    fn listed(&self) -> Client {
        let (paired, expires) = match self.state {
            State::Waiting { expires, .. } => (None, Some(expires)),
            State::Paired { paired, .. } => (Some(paired), None),
        };

        Client {
            id: self.id.clone(),
            name: self.name.clone(),
            access: self.access,
            paired,
            expires,
        }
    }

    /// True for a pairing code that ended, and that nobody used.
    fn ended(&self, now: u64) -> bool {
        matches!(self.state, State::Waiting { expires, .. } if now >= expires)
    }
}

// @lat: [[architecture#Key abstractions#The paired clients]]
/// The paired clients of a server, in the storage beside the vault.
///
/// It needs no server key, so it works on a locked server, and the host can use it with no
/// server at all: the command `kessl server clients` lists, adds, and removes a client with it.
#[derive(Clone)]
pub struct Clients {
    storage: Storage,
    clock: Arc<dyn Clock>,
}

impl Clients {
    pub fn new(storage: Storage, clock: Arc<dyn Clock>) -> Self {
        Self { storage, clock }
    }

    /// Makes a pairing code for a new client with this name and this access. The code works once,
    /// for ten minutes.
    ///
    /// A host with no local socket calls this when it made its vault, for its first `full`
    /// client.
    pub async fn pairing_code(
        &self,
        name: &str,
        access: ClientAccess,
    ) -> Result<PairingCode, Error> {
        check_name(name)?;
        self.remove_ended_codes().await?;

        let id = random_hex(ID_LENGTH / 2)?;
        let code = format!("{id}{}", random_hex(CODE_BYTES)?);
        let record = Record {
            version: VERSION,
            id,
            name: name.to_owned(),
            access,
            state: State::Waiting {
                code_hash: hash(&code),
                expires: self.now() + CODE_LASTS,
            },
        };
        self.write(&record, PutMode::Create).await?;

        Ok(PairingCode {
            client: record.listed(),
            code,
        })
    }

    /// Pairs the client that sends a pairing code, and gives its token. A code that is wrong, that
    /// a client used, or that ended gives [`Error::WrongCode`].
    pub async fn pair(&self, code: &str) -> Result<Paired, Error> {
        let (record, read) = self.holder_of(code).await?.ok_or(Error::WrongCode)?;
        let State::Waiting { code_hash, .. } = &record.state else {
            return Err(Error::WrongCode);
        };
        if record.ended(self.now()) || !same(&hash(code), code_hash) {
            return Err(Error::WrongCode);
        }

        let token = format!("{}{}", record.id, random_hex(TOKEN_BYTES)?);
        let paired = Record {
            state: State::Paired {
                token_hash: hash(&token),
                paired: self.now(),
            },
            ..record
        };
        // The write takes place only while the storage holds the file that this request read, so
        // one code pairs one client, also across the servers of a vault, and a client that
        // another process removed meanwhile stays removed.
        let written = self.write(&paired, PutMode::Update(read)).await;
        match written {
            Ok(()) => {}
            Err(Error::Storage(
                object_store::Error::Precondition { .. } | object_store::Error::NotFound { .. },
            )) => return Err(Error::WrongCode),
            Err(error) => return Err(error),
        }

        Ok(Paired {
            client: paired.listed(),
            token,
        })
    }

    /// Pairs a new client with this name and this access at once, with no pairing code, and gives
    /// its client token. Only the host decides that a request may pair this way: the server takes
    /// it over the socket of the vault alone, which only its own user can open.
    pub async fn pair_here(&self, name: &str, access: ClientAccess) -> Result<Paired, Error> {
        check_name(name)?;

        let id = random_hex(ID_LENGTH / 2)?;
        let token = format!("{id}{}", random_hex(TOKEN_BYTES)?);
        let record = Record {
            version: VERSION,
            id,
            name: name.to_owned(),
            access,
            state: State::Paired {
                token_hash: hash(&token),
                paired: self.now(),
            },
        };
        self.write(&record, PutMode::Create).await?;

        Ok(Paired {
            client: record.listed(),
            token,
        })
    }

    /// Every paired client, and every client whose pairing code still waits for it.
    pub async fn list(&self) -> Result<Vec<Client>, Error> {
        let now = self.now();

        let mut clients: Vec<Client> = self
            .records()
            .await?
            .iter()
            .filter(|record| !record.ended(now))
            .map(Record::listed)
            .collect();
        clients.sort_by(|one, other| (&one.name, &one.id).cmp(&(&other.name, &other.id)));

        Ok(clients)
    }

    /// Removes a client, or the pairing code of a client that did not pair yet. The token of a
    /// removed client stops working at once.
    pub async fn remove(&self, id: &str) -> Result<(), Error> {
        let path = path_of(id).ok_or(Error::NoClient)?;

        // A storage with the S3 API deletes a file that is not there without an error.
        match self.storage.head(&path).await {
            Ok(_) => {}
            Err(object_store::Error::NotFound { .. }) => return Err(Error::NoClient),
            Err(error) => return Err(error.into()),
        }
        self.storage.delete(&path).await?;

        Ok(())
    }

    /// The access of the paired client that has this token, or `None` for a token of no client.
    ///
    /// It reads the storage on every call, so a removed client stops working at once, also when
    /// another process removed it.
    pub(crate) async fn access_of(&self, token: &str) -> Result<Option<ClientAccess>, Error> {
        let Some((record, _)) = self.holder_of(token).await? else {
            return Ok(None);
        };
        let State::Paired { token_hash, .. } = &record.state else {
            return Ok(None);
        };
        if !same(&hash(token), token_hash) {
            return Ok(None);
        }

        Ok(Some(record.access))
    }

    /// The time of the clock of the host, in seconds since the Unix epoch.
    fn now(&self) -> u64 {
        self.clock.now().as_secs()
    }

    /// The client whose id a token or a pairing code starts with.
    async fn holder_of(&self, secret: &str) -> Result<Option<(Record, UpdateVersion)>, Error> {
        match secret.get(..ID_LENGTH) {
            Some(id) => self.read(id).await,
            None => Ok(None),
        }
    }

    async fn records(&self) -> Result<Vec<Record>, Error> {
        let folder = Path::from(FOLDER);
        let files: Vec<ObjectMeta> = self.storage.list(Some(&folder)).try_collect().await?;

        let mut records = Vec::new();
        for file in files {
            let name = file.location.filename().unwrap_or_default();
            let id = name.strip_suffix(FILE_ENDING).unwrap_or_default();

            // A file that another request removed after the list is no client.
            if let Some((record, _)) = self.read(id).await? {
                records.push(record);
            }
        }

        Ok(records)
    }

    async fn remove_ended_codes(&self) -> Result<(), Error> {
        let now = self.now();

        for record in self.records().await? {
            if record.ended(now) {
                self.storage.delete(&file_of(&record.id)).await?;
            }
        }

        Ok(())
    }

    /// The client of an id and the version of its file, or `None` when the storage holds no such
    /// client. The name of the file gives the id.
    async fn read(&self, id: &str) -> Result<Option<(Record, UpdateVersion)>, Error> {
        let Some(path) = path_of(id) else {
            return Ok(None);
        };
        let result = match self.storage.get(&path).await {
            Ok(result) => result,
            Err(object_store::Error::NotFound { .. }) => return Ok(None),
            Err(error) => return Err(error.into()),
        };

        let read = UpdateVersion {
            e_tag: result.meta.e_tag.clone(),
            version: result.meta.version.clone(),
        };
        let file = result.bytes().await?;

        let record: Record = serde_json::from_slice(&file)
            .map_err(|error| Error::ClientFile(format!("{path}: {error}")))?;
        if record.version != VERSION {
            let reason = format!("{path}: version {} is not known", record.version);
            return Err(Error::ClientFile(reason));
        }

        let record = Record {
            id: id.to_owned(),
            ..record
        };

        Ok(Some((record, read)))
    }

    async fn write(&self, record: &Record, mode: PutMode) -> Result<(), Error> {
        let file = serde_json::to_vec(record).expect("a client turns to JSON");

        self.storage
            .put_opts(&file_of(&record.id), file.into(), mode.into())
            .await?;

        Ok(())
    }
}

/// The file of an id, or `None` for a text that is no id: 16 lowercase hex characters.
fn path_of(id: &str) -> Option<Path> {
    let is_lowercase_hex = id
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    if id.len() != ID_LENGTH || !is_lowercase_hex {
        return None;
    }

    Some(file_of(id))
}

fn file_of(id: &str) -> Path {
    Path::from_iter([FOLDER, &format!("{id}{FILE_ENDING}")])
}

/// A client name has from 1 to 64 characters, and no control character, because a terminal
/// prints it.
fn check_name(name: &str) -> Result<(), Error> {
    let length = name.chars().count();
    if !(1..=MAX_NAME_LENGTH).contains(&length) || name.chars().any(char::is_control) {
        return Err(Error::ClientName);
    }

    Ok(())
}

/// The lowercase hex of the SHA-256 of a token or of a pairing code. Both hold random bytes that
/// nobody can guess, so a plain hash keeps them.
fn hash(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

/// Compares two hashes in constant time.
fn same(one: &str, other: &str) -> bool {
    one.as_bytes().ct_eq(other.as_bytes()).into()
}

fn random_hex(bytes: usize) -> Result<String, getrandom::Error> {
    let mut random = vec![0u8; bytes];
    getrandom::fill(&mut random)?;

    Ok(hex::encode(random))
}
