//! The storage code of the vault: the layout, the file formats, and the slots.
//! Nothing here knows a kind.

use std::io::Write;
use std::iter;
use std::marker::PhantomData;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use futures_util::TryStreamExt;
use hmac::{Hmac, KeyInit, Mac};
use object_store::{ObjectMeta, ObjectStoreExt, PutMode, UpdateVersion, path::Path};
use rand::RngExt;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::vault::{
    Error, KeyPair, Secret, Storage,
    utils::{base64_bytes, is_lowercase_hex},
};

mod copy;

pub use copy::Copied;

const VERSION: u32 = 1;
const FOLDER: &str = "vault";
const META_FILE: &str = "meta.age";

/// One item of the vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry<S = Secret> {
    /// Lowercase hex. The id of a passkey is the hex of its credential id.
    pub id: String,
    pub site: String,
    pub name: String,
    /// The seconds since the Unix epoch.
    pub created: u64,
    /// The seconds since the Unix epoch.
    pub updated: u64,
    pub secret: S,
    /// The file of the storage that the entry was read from. A new entry has none.
    #[serde(skip)]
    file: Option<UpdateVersion>,
}

impl<S> Entry<S> {
    /// Makes an entry with a random id. `now` is the seconds since the Unix epoch.
    pub fn new(site: &str, name: &str, secret: S, now: u64) -> Self {
        let id: [u8; 16] = rand::rng().random();

        Self {
            id: hex::encode(id),
            site: site.to_owned(),
            name: name.to_owned(),
            created: now,
            updated: now,
            secret,
            file: None,
        }
    }
}

/// Two entries are equal when they hold the same. The file that one was read from does not count.
impl<S: PartialEq> PartialEq for Entry<S> {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.site == other.site
            && self.name == other.name
            && self.created == other.created
            && self.updated == other.updated
            && self.secret == other.secret
    }
}

impl<S: Eq> Eq for Entry<S> {}

/// An open vault: a storage, and the server key that opens its files.
///
/// `S` is the secret of an entry. The storage code takes any secret that turns
/// to and from JSON, so it knows no kind.
pub struct Vault<S = Secret> {
    pub(crate) storage: Storage,
    pub(crate) server_key: age::pq::Identity,
    site_key: [u8; 32],
    recipients: Mutex<Recipients>,
    secrets: PhantomData<fn() -> S>,
}

/// The list of recipients, as `meta.age` held it when the vault looked last.
struct Recipients {
    list: Arc<[age::pq::Recipient]>,
    /// The `meta.age` that the list came from. Another one in the storage is a list that changed.
    file: UpdateVersion,
}

/// The mark that a deleted entry leaves at its path, so a copy from another storage does not
/// bring the entry back.
#[derive(Serialize, Deserialize)]
struct Mark {
    id: String,
    site: String,
    /// The seconds since the Unix epoch.
    deleted: u64,
}

/// What a file at the path of an entry says of itself before its kind is read: where it
/// belongs, and its time. A mark has `deleted`, and an entry has `updated`.
#[derive(Deserialize)]
struct Head {
    id: String,
    site: String,
    deleted: Option<u64>,
    updated: Option<u64>,
}

/// A file at the path of an entry, opened: its head, its JSON, and the name that the storage
/// gave it.
struct Opened {
    head: Head,
    json: Zeroizing<Vec<u8>>,
    read: UpdateVersion,
}

#[derive(Serialize, Deserialize)]
struct Meta {
    #[serde(with = "base64_bytes")]
    site_key: [u8; 32],
    recipients: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct Versioned<T> {
    version: u32,
    #[serde(flatten)]
    content: T,
}

impl<S: Serialize + DeserializeOwned> Vault<S> {
    /// Makes a new vault in a storage that holds none. The server key and the
    /// recovery key get the first two slots of every file.
    pub async fn create(
        storage: Storage,
        server_key: &KeyPair,
        recovery_key: &KeyPair,
    ) -> Result<Self, Error> {
        let recipients = vec![server_key.0.to_public(), recovery_key.0.to_public()];
        let meta = Meta {
            site_key: rand::rng().random(),
            recipients: recipients.iter().map(ToString::to_string).collect(),
        };

        let file = seal(&recipients, &meta)?;
        let file = match write(&storage, &meta_path(), file, None).await {
            Err(Error::Exists) => return Err(Error::VaultExists),
            written => written?,
        };

        Ok(Self {
            storage,
            server_key: server_key.0.clone(),
            site_key: meta.site_key,
            recipients: Mutex::new(Recipients {
                list: recipients.into(),
                file,
            }),
            secrets: PhantomData,
        })
    }

    /// Opens the vault of a storage with a server key that has a slot in it.
    pub async fn open(storage: Storage, server_key: &KeyPair) -> Result<Self, Error> {
        let (meta, recipients) = match read_meta(&storage, &server_key.0).await {
            Err(Error::Decrypt(age::DecryptError::NoMatchingKeys)) => return Err(Error::NoSlot),
            read => read?,
        };

        Ok(Self {
            storage,
            server_key: server_key.0.clone(),
            site_key: meta.site_key,
            recipients: Mutex::new(recipients),
            secrets: PhantomData,
        })
    }

    /// Writes the file of an entry, only when the storage still holds what the entry was read
    /// from, so the write of another server is never lost with no error.
    ///
    /// A new entry needs a path with no file or with a delete mark, else it gives
    /// [`Error::Exists`]. An entry that the vault gave needs its file as it was, else it gives
    /// [`Error::Changed`]. Then the caller reads the entry again and repeats its change.
    ///
    /// When the list of recipients changes during the write, the vault writes the file again
    /// for the new list. When another writer changed the file before that second write, the
    /// first write already landed, and the change of the other writer is the later one.
    pub async fn put(&self, entry: &Entry<S>) -> Result<(), Error> {
        let path = self.entry_path(&entry.site, &entry.id)?;

        match self.write_sealed(&path, entry, entry.file.clone()).await {
            Err(Error::Exists) if entry.file.is_none() => {}
            written => return written,
        }

        // The path holds a file. The mark of a deleted entry gives its place to a new entry,
        // which must be later than the mark, so a copy keeps the entry.
        loop {
            let opened = self.open_at(&path).await?;
            let Some(deleted) = opened.head.deleted else {
                return Err(Error::Exists);
            };

            let mut later = serde_json::to_value(entry)?;
            later["updated"] = entry.updated.max(deleted + 1).into();
            match self.write_sealed(&path, &later, Some(opened.read)).await {
                Err(Error::Changed) => continue,
                written => return written,
            }
        }
    }

    /// Writes the file at the path of an entry for the list of recipients now, only when the
    /// storage still holds the file `read`.
    async fn write_sealed<T: Serialize>(
        &self,
        path: &Path,
        content: &T,
        mut read: Option<UpdateVersion>,
    ) -> Result<(), Error> {
        let first = read.clone();

        // A recipient can get its slot between the look at the list and the write. So the
        // vault looks again after the write, and it writes the file again for a new list.
        loop {
            let recipients = self.recipients().await?;
            let file = seal(&recipients, content)?;
            let is_again = read.is_some() && read != first;
            let written = match write(&self.storage, path, file, read).await {
                Err(Error::Changed) if is_again => return Ok(()),
                written => written?,
            };

            if recipients == self.recipients().await? {
                return Ok(());
            }
            read = Some(written);
        }
    }

    pub async fn get(&self, site: &str, id: &str) -> Result<Entry<S>, Error> {
        let path = self.entry_path(site, id)?;

        self.read(&path).await
    }

    /// The entries of one site.
    pub async fn list(&self, site: &str) -> Result<Vec<Entry<S>>, Error> {
        let site_folder = Path::from_iter([FOLDER, &self.site_hash(site)]);

        self.read_all(&site_folder).await
    }

    /// The entries of all sites.
    pub async fn list_all(&self) -> Result<Vec<Entry<S>>, Error> {
        self.read_all(&Path::from(FOLDER)).await
    }

    /// Deletes an entry: its file becomes the mark of the delete, so a copy from another
    /// storage does not bring the entry back. `now` is the seconds since the Unix epoch. The
    /// mark is never older than the entry, also when the clock of another server is ahead.
    ///
    /// When another writer changed the entry at the same moment, the vault reads it again and
    /// deletes it then.
    pub async fn delete(&self, site: &str, id: &str, now: u64) -> Result<(), Error> {
        let path = self.entry_path(site, id)?;

        loop {
            let opened = self.open_at(&path).await?;
            if opened.head.deleted.is_some() {
                return Err(Error::NotFound);
            }

            let mark = Mark {
                id: id.to_owned(),
                site: site.to_owned(),
                deleted: now.max(opened.head.updated.unwrap_or_default()),
            };
            match self.write_sealed(&path, &mark, Some(opened.read)).await {
                Err(Error::Changed) => continue,
                deleted => return deleted,
            }
        }
    }

    /// Gives a recipient a slot in every file of the vault. A recipient is the text that
    /// [`KeyPair::recipient`] gives, such as the one of the server key of a second server.
    ///
    /// The vault writes `meta.age` with the recipient in its list, and then every file again
    /// for that list. `meta.age` is the first file, so a server that runs writes each file for
    /// the new list from then on. A run that stops halfway leaves files that the recipient
    /// cannot open, and a second run finishes the work.
    pub async fn add_recipient(&self, recipient: &str) -> Result<(), Error> {
        let recipient: age::pq::Recipient =
            recipient.parse().map_err(|_| Error::InvalidRecipient)?;
        let recipients = self.write_recipient(recipient).await?;

        write_files_again(&self.storage, &self.server_key, &recipients, None).await?;

        Ok(())
    }

    /// Writes `meta.age` with one more recipient in its list, and gives the new list. When
    /// another command changes `meta.age` at the same moment, it reads the list again.
    async fn write_recipient(
        &self,
        recipient: age::pq::Recipient,
    ) -> Result<Vec<age::pq::Recipient>, Error> {
        loop {
            let (meta, known) = read_meta(&self.storage, &self.server_key).await?;
            let mut recipients = known.list.to_vec();
            if !recipients.contains(&recipient) {
                recipients.push(recipient.clone());
            }

            let meta = Meta {
                site_key: meta.site_key,
                recipients: recipients.iter().map(ToString::to_string).collect(),
            };
            let file = seal(&recipients, &meta)?;
            match write(&self.storage, &meta_path(), file, Some(known.file)).await {
                Err(Error::Changed) => continue,
                written => written?,
            };

            return Ok(recipients);
        }
    }

    /// The list of recipients of the vault now. Another server can get a slot while this one
    /// runs, so the vault looks at `meta.age` and reads it again when it changed.
    pub(crate) async fn recipients(&self) -> Result<Arc<[age::pq::Recipient]>, Error> {
        let stored = version_of(&self.storage.head(&meta_path()).await?);
        {
            let known = self.known_recipients();
            let is_named = stored.e_tag.is_some() || stored.version.is_some();
            if is_named && stored == known.file {
                return Ok(known.list.clone());
            }
        }

        let (_, recipients) = read_meta(&self.storage, &self.server_key).await?;
        let list = recipients.list.clone();
        *self.known_recipients() = recipients;

        Ok(list)
    }

    fn known_recipients(&self) -> MutexGuard<'_, Recipients> {
        self.recipients
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    async fn read_all(&self, folder: &Path) -> Result<Vec<Entry<S>>, Error> {
        let files: Vec<ObjectMeta> = self.storage.list(Some(folder)).try_collect().await?;

        let mut entries = Vec::new();
        for file in files {
            if file.location == meta_path() {
                continue;
            }

            match self.read(&file.location).await {
                Err(Error::NotFound) => continue,
                entry => entries.push(entry?),
            }
        }

        Ok(entries)
    }

    /// Reads the entry at a path. A delete mark is no entry, and gives [`Error::NotFound`].
    async fn read(&self, path: &Path) -> Result<Entry<S>, Error> {
        let opened = self.open_at(path).await?;
        if opened.head.deleted.is_some() {
            return Err(Error::NotFound);
        }

        let mut entry: Entry<S> = read_json(&opened.json)?;
        entry.file = Some(opened.read);

        Ok(entry)
    }

    /// Opens the file at the path of an entry: an entry or the mark of its delete.
    async fn open_at(&self, path: &Path) -> Result<Opened, Error> {
        let result = match self.storage.get(path).await {
            Ok(result) => result,
            Err(object_store::Error::NotFound { .. }) => return Err(Error::NotFound),
            Err(error) => return Err(error.into()),
        };
        let read = version_of(&result.meta);
        let (head, json) = self.head_of(path, &result.bytes().await?)?;

        Ok(Opened { head, json, read })
    }

    /// Opens a file at the path of an entry, and reads its head.
    fn head_of(&self, path: &Path, file: &[u8]) -> Result<(Head, Zeroizing<Vec<u8>>), Error> {
        let json = Zeroizing::new(age::decrypt(&self.server_key, file)?);
        let head: Head = read_json(&json)?;

        // Who can write to the storage can move a file. An entry counts only
        // at the path that its own site and id give.
        let own_path = self.entry_path(&head.site, &head.id).ok();
        if own_path.as_ref() != Some(path) {
            let reason = format!("{path} holds the entry of another path");
            return Err(Error::InvalidFile(reason));
        }

        Ok((head, json))
    }

    fn entry_path(&self, site: &str, id: &str) -> Result<Path, Error> {
        if !is_lowercase_hex(id) {
            return Err(Error::InvalidId);
        }

        let file_name = format!("{id}.age");
        Ok(Path::from_iter([FOLDER, &self.site_hash(site), &file_name]))
    }

    fn site_hash(&self, site: &str) -> String {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.site_key).expect("HMAC takes a key of any length");
        mac.update(site.as_bytes());

        hex::encode(&mac.finalize().into_bytes()[..16])
    }
}

/// Gives one server a new server key: the new server key takes the slot of the old one in every
/// file. The slots of the recovery key and of the other servers stay.
///
/// `opener` opens the vault: the recovery key, or the old server key itself. `old` is the
/// recipient of the old server key. With none, the vault must have one server key, and that one
/// is the old one.
///
/// `meta.age` is the first file, as for a new recipient. From then on, a server that runs writes
/// each file for the new list, and the old server key reads no list. Then the vault writes again
/// every file that the new server key does not open, and it looks again until it finds none. So a
/// server that runs with the old server key and writes once more leaves no file behind.
///
/// A run that stops halfway leaves every file open to the recovery key and to the other servers.
/// A second run finishes the work: its `old` is the recipient of the new server key of the run
/// that stopped.
pub async fn replace_server_key(
    storage: &Storage,
    opener: &KeyPair,
    old: Option<&str>,
    new: &KeyPair,
) -> Result<(), Error> {
    let recipients = loop {
        let (mut meta, known) = match read_meta(storage, &opener.0).await {
            Err(Error::Decrypt(age::DecryptError::NoMatchingKeys)) => return Err(Error::NoSlot),
            read => read?,
        };

        // The recovery key is the second recipient of every vault, and every other one is a
        // server.
        let recovery_key = meta.recipients.get(1).cloned();
        let server_keys: Vec<String> = meta
            .recipients
            .iter()
            .filter(|recipient| Some(*recipient) != recovery_key.as_ref())
            .cloned()
            .collect();
        let old = match (old, server_keys.as_slice()) {
            (Some(old), _) if server_keys.iter().any(|server_key| server_key == old) => {
                old.to_owned()
            }
            (Some(_), _) => return Err(Error::NoSlot),
            (None, [only]) => only.clone(),
            (None, _) => return Err(Error::WhichServerKey(server_keys)),
        };
        let opener_recipient = opener.recipient();
        if Some(&opener_recipient) != recovery_key.as_ref() && opener_recipient != old {
            return Err(Error::WrongRecoveryKey);
        }

        let slot = meta
            .recipients
            .iter()
            .position(|recipient| *recipient == old)
            .expect("the old server key is a recipient of the vault");
        let mut recipients = known.list.to_vec();
        recipients[slot] = new.0.to_public();
        meta.recipients[slot] = new.recipient();
        let file = seal(&recipients, &meta)?;
        match write(storage, &meta_path(), file, Some(known.file)).await {
            Err(Error::Changed) => continue,
            written => written?,
        };

        break recipients;
    };

    while write_files_again(storage, &opener.0, &recipients, Some(&new.0)).await? > 0 {}

    Ok(())
}

/// Writes every file but `meta.age` again for a list of recipients, with a key pair that has a
/// slot in it. It skips a file that `done` opens already, and it gives the number of files that
/// it wrote.
async fn write_files_again(
    storage: &Storage,
    key_pair: &age::pq::Identity,
    recipients: &[age::pq::Recipient],
    done: Option<&age::pq::Identity>,
) -> Result<usize, Error> {
    let files: Vec<ObjectMeta> = storage
        .list(Some(&Path::from(FOLDER)))
        .try_collect()
        .await?;

    let mut written = 0;
    for file in files {
        if file.location == meta_path() {
            continue;
        }

        if seal_again(storage, key_pair, &file.location, recipients, done).await? {
            written += 1;
        }
    }

    Ok(written)
}

/// Writes one file again for a list of recipients, with a key pair that has a slot in it. It
/// reads a file again that a server changed at the same moment, it leaves a file that is gone,
/// and it leaves a file that `done` opens already. It says if it wrote the file.
async fn seal_again(
    storage: &Storage,
    key_pair: &age::pq::Identity,
    path: &Path,
    recipients: &[age::pq::Recipient],
    done: Option<&age::pq::Identity>,
) -> Result<bool, Error> {
    loop {
        let result = match storage.get(path).await {
            Ok(result) => result,
            Err(object_store::Error::NotFound { .. }) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let read = version_of(&result.meta);
        let old_file = result.bytes().await?;
        if done.is_some_and(|done| opens(done, &old_file)) {
            return Ok(false);
        }
        let content = age::decrypt(key_pair, &old_file)?;

        let file = encrypt(recipients, &content)?;
        match write(storage, path, file, Some(read)).await {
            Err(Error::Changed) => continue,
            written => written?,
        };

        return Ok(true);
    }
}

/// True when a key pair has a slot in an `age` file. It reads the header only.
fn opens(key_pair: &age::pq::Identity, file: &[u8]) -> bool {
    let Ok(decryptor) = age::Decryptor::new_buffered(file) else {
        return false;
    };

    decryptor
        .decrypt(iter::once(key_pair as &dyn age::Identity))
        .is_ok()
}

fn meta_path() -> Path {
    Path::from_iter([FOLDER, META_FILE])
}

/// Reads `meta.age` with the slot of the server key.
async fn read_meta(
    storage: &Storage,
    server_key: &age::pq::Identity,
) -> Result<(Meta, Recipients), Error> {
    let result = match storage.get(&meta_path()).await {
        Ok(result) => result,
        Err(object_store::Error::NotFound { .. }) => return Err(Error::NoVault),
        Err(error) => return Err(error.into()),
    };
    let file = version_of(&result.meta);
    let meta: Meta = unseal(server_key, &result.bytes().await?)?;

    let list = meta
        .recipients
        .iter()
        .map(|text| text.parse())
        .collect::<Result<_, _>>()
        .map_err(|reason: &str| Error::InvalidFile(reason.to_owned()))?;

    Ok((meta, Recipients { list, file }))
}

/// The name that a storage gives a file that it holds: its tag, and its version when the
/// storage keeps versions. Another name at the same path is another file.
fn version_of(file: &ObjectMeta) -> UpdateVersion {
    UpdateVersion {
        e_tag: file.e_tag.clone(),
        version: file.version.clone(),
    }
}

/// Writes a file only when the storage still holds the file that the writer read. `read` is
/// that file, or `None` for a path that held no file. It gives the file that it wrote.
///
/// A file that is there against `None` gives `Error::Exists`. A file that another writer
/// changed or took away gives `Error::Changed`.
async fn write(
    storage: &Storage,
    path: &Path,
    file: Vec<u8>,
    read: Option<UpdateVersion>,
) -> Result<UpdateVersion, Error> {
    let mode = match read {
        Some(read) => PutMode::Update(read),
        None => PutMode::Create,
    };

    match storage.put_opts(path, file.into(), mode.into()).await {
        Ok(written) => Ok(written.into()),
        Err(object_store::Error::AlreadyExists { .. }) => Err(Error::Exists),
        Err(object_store::Error::Precondition { .. }) => Err(Error::Changed),
        Err(object_store::Error::NotFound { .. }) => Err(Error::Changed),
        Err(error) => Err(error.into()),
    }
}

/// Makes the `age` file of a value: its JSON, encrypted to every recipient.
/// Each recipient is one slot.
pub(crate) fn seal<T: Serialize>(
    recipients: &[age::pq::Recipient],
    content: &T,
) -> Result<Vec<u8>, Error> {
    let versioned = Versioned {
        version: VERSION,
        content,
    };
    let json = Zeroizing::new(serde_json::to_vec(&versioned)?);

    Ok(encrypt(recipients, &json)?)
}

fn encrypt(
    recipients: &[age::pq::Recipient],
    plaintext: &[u8],
) -> Result<Vec<u8>, age::EncryptError> {
    let slots = recipients.iter().map(|recipient| recipient as _);
    let encryptor = age::Encryptor::with_recipients(slots)?;

    let mut file = Vec::new();
    let mut writer = encryptor.wrap_output(&mut file)?;
    writer.write_all(plaintext)?;
    writer.finish()?;

    Ok(file)
}

/// Opens an `age` file with the slot of one key and reads its JSON.
pub(crate) fn unseal<T: DeserializeOwned>(
    key: &age::pq::Identity,
    file: &[u8],
) -> Result<T, Error> {
    // The JSON of a service key holds the server key, so it is wiped when it is dropped.
    let json = Zeroizing::new(age::decrypt(key, file)?);

    read_json(&json)
}

/// Reads the JSON of a file of the vault, of a version that the vault knows.
fn read_json<T: DeserializeOwned>(json: &[u8]) -> Result<T, Error> {
    let versioned: Versioned<T> = serde_json::from_slice(json)?;
    if versioned.version != VERSION {
        let reason = format!("version {} is not known", versioned.version);
        return Err(Error::InvalidFile(reason));
    }

    Ok(versioned.content)
}
