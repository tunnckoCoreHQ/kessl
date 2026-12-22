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
    utils::{base64_bytes, is_lowercase_hex, random_hex},
};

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
    // @lat: [[storage#The layout]]
    /// Makes an entry with a random id, as long as the credential id of a passkey. `now` is the
    /// seconds since the Unix epoch.
    pub fn new(site: &str, name: &str, secret: S, now: u64) -> Self {
        Self {
            id: random_hex::<32>(),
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
    known_recipients: Mutex<KnownRecipients>,
    secrets: PhantomData<fn() -> S>,
}

/// The recipients of the vault, as `meta.age` held them when the vault looked last.
struct KnownRecipients {
    /// The recipients in the order of their slots: the server key, then the recovery key.
    list: Arc<[age::pq::Recipient]>,
    /// The `meta.age` that the list came from. Another one in the storage holds a new server key.
    file: UpdateVersion,
}

/// What a file at the path of an entry says of itself before its kind is read: where it
/// belongs.
#[derive(Deserialize)]
struct Head {
    id: String,
    site: String,
}

/// A file at the path of an entry, opened: its JSON, and the name that the storage gave it.
struct Opened {
    json: Zeroizing<Vec<u8>>,
    read: UpdateVersion,
}

#[derive(Serialize, Deserialize)]
struct Meta {
    #[serde(with = "base64_bytes")]
    site_key: [u8; 32],
    recipients: Recipients,
}

/// The recipient of each key that has a slot in every file of the vault.
#[derive(Serialize, Deserialize)]
struct Recipients {
    server_key: String,
    recovery_key: String,
}

impl Recipients {
    /// The recipients in the order of their slots: the server key, then the recovery key.
    fn parse(&self) -> Result<Arc<[age::pq::Recipient]>, Error> {
        [&self.server_key, &self.recovery_key]
            .into_iter()
            .map(|text| text.parse())
            .collect::<Result<_, _>>()
            .map_err(|reason: &str| Error::InvalidFile(reason.to_owned()))
    }
}

#[derive(Serialize, Deserialize)]
struct Versioned<T> {
    version: u32,
    #[serde(flatten)]
    content: T,
}

impl<S: Serialize + DeserializeOwned> Vault<S> {
    /// Makes a new vault in a storage that holds none. The server key and the
    /// recovery key get the two slots of every file.
    pub async fn create(
        storage: Storage,
        server_key: &KeyPair,
        recovery_key: &KeyPair,
    ) -> Result<Self, Error> {
        let meta = Meta {
            site_key: rand::rng().random(),
            recipients: Recipients {
                server_key: server_key.recipient(),
                recovery_key: recovery_key.recipient(),
            },
        };
        let list = meta.recipients.parse()?;

        let file = seal(&list, &meta)?;
        let file = match write(&storage, &meta_path(), file, None).await {
            Err(Error::Exists) => return Err(Error::VaultExists),
            written => written?,
        };

        Ok(Self {
            storage,
            server_key: server_key.0.clone(),
            site_key: meta.site_key,
            known_recipients: Mutex::new(KnownRecipients { list, file }),
            secrets: PhantomData,
        })
    }

    /// Opens the vault of a storage with a server key that has a slot in it.
    pub async fn open(storage: Storage, server_key: &KeyPair) -> Result<Self, Error> {
        let (meta, known) = read_meta(&storage, &server_key.0).await?;

        Ok(Self {
            storage,
            server_key: server_key.0.clone(),
            site_key: meta.site_key,
            known_recipients: Mutex::new(known),
            secrets: PhantomData,
        })
    }

    // @lat: [[storage#Two writers]]
    /// Writes the file of an entry, only when the storage still holds what the entry was read
    /// from: [`Error::Exists`] for a new entry, [`Error::Changed`] for a changed one.
    pub async fn put(&self, entry: &Entry<S>) -> Result<(), Error> {
        let path = self.entry_path(&entry.site, &entry.id)?;
        let recipients = self.recipients().await?;

        let file = seal(&recipients, entry)?;
        write(&self.storage, &path, file, entry.file.clone()).await?;

        Ok(())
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

    // @lat: [[storage#The slots]]
    /// Deletes an entry: it removes the file of the entry. A server key that lost its slot
    /// deletes nothing, as it writes nothing.
    pub async fn delete(&self, site: &str, id: &str) -> Result<(), Error> {
        let path = self.entry_path(site, id)?;
        self.recipients().await?;
        // The file must be an entry of this path that the server key opens.
        self.open_at(&path).await?;

        match self.storage.delete(&path).await {
            Ok(()) => Ok(()),
            Err(object_store::Error::NotFound { .. }) => Err(Error::NotFound),
            Err(error) => Err(error.into()),
        }
    }

    // @lat: [[storage#The slots]]
    /// The recipients of the vault now, in the order of their slots, or [`Error::NoSlot`] for a
    /// server key that lost its slot.
    pub(crate) async fn recipients(&self) -> Result<Arc<[age::pq::Recipient]>, Error> {
        let stored = version_of(&self.storage.head(&meta_path()).await?);
        {
            let known = self.known_recipients();
            let is_named = stored.e_tag.is_some() || stored.version.is_some();
            if is_named && stored == known.file {
                return Ok(known.list.clone());
            }
        }

        let (_, known) = read_meta(&self.storage, &self.server_key).await?;
        let list = known.list.clone();
        *self.known_recipients() = known;

        Ok(list)
    }

    fn known_recipients(&self) -> MutexGuard<'_, KnownRecipients> {
        self.known_recipients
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

    /// Reads the entry at a path.
    async fn read(&self, path: &Path) -> Result<Entry<S>, Error> {
        let opened = self.open_at(path).await?;

        let mut entry: Entry<S> = read_json(&opened.json)?;
        entry.file = Some(opened.read);

        Ok(entry)
    }

    /// Opens the file at the path of an entry, before its kind is read.
    async fn open_at(&self, path: &Path) -> Result<Opened, Error> {
        let result = match self.storage.get(path).await {
            Ok(result) => result,
            Err(object_store::Error::NotFound { .. }) => return Err(Error::NotFound),
            Err(error) => return Err(error.into()),
        };
        let read = version_of(&result.meta);
        // A file that the server key does not open is one where the key has no slot, as a
        // server whose key lost its slot to a new server key finds.
        let json = match age::decrypt(&self.server_key, &result.bytes().await?) {
            Err(age::DecryptError::NoMatchingKeys) => return Err(Error::NoSlot),
            opened => Zeroizing::new(opened?),
        };
        let head: Head = read_json(&json)?;

        // Who can write to the storage can move a file. An entry counts only
        // at the path that its own site and id give.
        let own_path = self.entry_path(&head.site, &head.id).ok();
        if own_path.as_ref() != Some(path) {
            let reason = format!("{path} holds the entry of another path");
            return Err(Error::InvalidFile(reason));
        }

        Ok(Opened { json, read })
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

// @lat: [[storage#A new server key]]
/// Gives the vault a new server key: the new server key takes the slot of the old one in every
/// file, and the slot of the recovery key stays.
///
/// `opener` opens the vault: the recovery key, or the old server key itself.
pub async fn replace_server_key(
    storage: &Storage,
    opener: &KeyPair,
    new: &KeyPair,
) -> Result<(), Error> {
    let recipients = loop {
        let (mut meta, known) = read_meta(storage, &opener.0).await?;
        // The recovery key stays offline, so it never takes the slot of the server key.
        if new.recipient() == meta.recipients.recovery_key {
            return Err(Error::RecoveryKeyAsServerKey);
        }

        meta.recipients.server_key = new.recipient();
        let recipients = meta.recipients.parse()?;
        let file = seal(&recipients, &meta)?;
        match write(storage, &meta_path(), file, Some(known.file)).await {
            Err(Error::Changed) => continue,
            written => written?,
        };

        break recipients;
    };

    write_files_again(storage, &opener.0, &recipients, &new.0).await
}

/// Writes every file but `meta.age` again for the recipients, with a key pair that has a slot in
/// it. It skips a file that `done` opens already, and it lists the files again until a pass
/// writes none, so a file that the old server wrote during a pass gets the new slot too.
async fn write_files_again(
    storage: &Storage,
    key_pair: &age::pq::Identity,
    recipients: &[age::pq::Recipient],
    done: &age::pq::Identity,
) -> Result<(), Error> {
    loop {
        let files: Vec<ObjectMeta> = storage
            .list(Some(&Path::from(FOLDER)))
            .try_collect()
            .await?;

        let mut written = false;
        for file in files {
            if file.location == meta_path() {
                continue;
            }

            if seal_again(storage, key_pair, &file.location, recipients, done).await? {
                written = true;
            }
        }

        if !written {
            return Ok(());
        }
    }
}

/// Writes one file again for the recipients, with a key pair that has a slot in it. It reads a
/// file again that a server changed at the same moment, it leaves a file that is gone, and it
/// leaves a file that `done` opens already. It says if it wrote the file.
async fn seal_again(
    storage: &Storage,
    key_pair: &age::pq::Identity,
    path: &Path,
    recipients: &[age::pq::Recipient],
    done: &age::pq::Identity,
) -> Result<bool, Error> {
    loop {
        let result = match storage.get(path).await {
            Ok(result) => result,
            Err(object_store::Error::NotFound { .. }) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let read = version_of(&result.meta);
        let old_file = result.bytes().await?;
        if opens(done, &old_file) {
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

/// Reads `meta.age` with one of its slots: the server key or the recovery key. A key with no
/// slot gets [`Error::NoSlot`].
async fn read_meta(
    storage: &Storage,
    key: &age::pq::Identity,
) -> Result<(Meta, KnownRecipients), Error> {
    let result = match storage.get(&meta_path()).await {
        Ok(result) => result,
        Err(object_store::Error::NotFound { .. }) => return Err(Error::NoVault),
        Err(error) => return Err(error.into()),
    };
    let file = version_of(&result.meta);
    let meta: Meta = match unseal(key, &result.bytes().await?) {
        Err(Error::Decrypt(age::DecryptError::NoMatchingKeys)) => return Err(Error::NoSlot),
        opened => opened?,
    };

    let list = meta.recipients.parse()?;

    Ok((meta, KnownRecipients { list, file }))
}

/// The name that a storage gives a file that it holds: its tag, and its version when the
/// storage keeps versions. Another name at the same path is another file.
pub(crate) fn version_of(file: &ObjectMeta) -> UpdateVersion {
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
pub(crate) async fn write(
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
    let json = Zeroizing::new(to_json(content)?);

    Ok(encrypt(recipients, &json)?)
}

/// The JSON of a file of the vault: a value, with the version that the vault writes.
pub(crate) fn to_json<T: Serialize>(content: &T) -> Result<Vec<u8>, Error> {
    let versioned = Versioned {
        version: VERSION,
        content,
    };

    Ok(serde_json::to_vec(&versioned)?)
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
pub(crate) fn read_json<T: DeserializeOwned>(json: &[u8]) -> Result<T, Error> {
    let versioned: Versioned<T> = serde_json::from_slice(json)?;
    if versioned.version != VERSION {
        let reason = format!("version {} is not known", versioned.version);
        return Err(Error::InvalidFile(reason));
    }

    Ok(versioned.content)
}
