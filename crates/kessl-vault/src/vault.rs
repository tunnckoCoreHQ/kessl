//! The storage code of the vault: the layout, the file formats, and the slots.
//! Nothing here knows a kind.

use std::io::Write;
use std::marker::PhantomData;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use futures_util::TryStreamExt;
use hmac::{Hmac, KeyInit, Mac};
use object_store::{ObjectMeta, ObjectStoreExt, PutMode, path::Path};
use rand::RngExt;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    Error, KeyPair, Secret, Storage,
    utils::{base64_bytes, is_lowercase_hex},
};

const VERSION: u32 = 1;
const FOLDER: &str = "vault";
const META_FILE: &str = "meta.age";

/// One item of the vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
        }
    }
}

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
    /// The tag that the storage gave for that `meta.age`. A new tag is a file that changed.
    e_tag: Option<String>,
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
        let written = storage
            .put_opts(&meta_path(), file.into(), PutMode::Create.into())
            .await;
        let e_tag = match written {
            Ok(written) => written.e_tag,
            Err(object_store::Error::AlreadyExists { .. }) => return Err(Error::VaultExists),
            Err(error) => return Err(error.into()),
        };

        Ok(Self {
            storage,
            server_key: server_key.0.clone(),
            site_key: meta.site_key,
            recipients: Mutex::new(Recipients {
                list: recipients.into(),
                e_tag,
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

    /// Writes the file of an entry. An entry with the same site and id is replaced.
    pub async fn put(&self, entry: &Entry<S>) -> Result<(), Error> {
        let path = self.entry_path(&entry.site, &entry.id)?;

        // A recipient can get its slot between the look at the list and the write. So the
        // vault looks again after the write, and it writes the file again for a new list.
        loop {
            let recipients = self.recipients().await?;
            let file = seal(&recipients, entry)?;
            self.storage.put(&path, file.into()).await?;

            if recipients == self.recipients().await? {
                return Ok(());
            }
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

    pub async fn delete(&self, site: &str, id: &str) -> Result<(), Error> {
        let path = self.entry_path(site, id)?;

        // A storage with the S3 API deletes a file that is not there without an error.
        match self.storage.head(&path).await {
            Ok(_) => {}
            Err(object_store::Error::NotFound { .. }) => return Err(Error::NotFound),
            Err(error) => return Err(error.into()),
        }
        self.storage.delete(&path).await?;

        Ok(())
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
        let mut recipients = self.recipients().await?.to_vec();
        if !recipients.contains(&recipient) {
            recipients.push(recipient);
        }

        let meta = Meta {
            site_key: self.site_key,
            recipients: recipients.iter().map(ToString::to_string).collect(),
        };
        let meta_file = seal(&recipients, &meta)?;
        self.storage.put(&meta_path(), meta_file.into()).await?;

        let files: Vec<ObjectMeta> = self
            .storage
            .list(Some(&Path::from(FOLDER)))
            .try_collect()
            .await?;
        for file in files {
            if file.location == meta_path() {
                continue;
            }

            let old_file = self.storage.get(&file.location).await?.bytes().await?;
            let content = age::decrypt(&self.server_key, &old_file)?;
            let new_file = encrypt(&recipients, &content)?;
            self.storage.put(&file.location, new_file.into()).await?;
        }

        Ok(())
    }

    /// The list of recipients of the vault now. Another server can get a slot while this one
    /// runs, so the vault looks at `meta.age` and reads it again when it changed.
    pub(crate) async fn recipients(&self) -> Result<Arc<[age::pq::Recipient]>, Error> {
        let stored = self.storage.head(&meta_path()).await?.e_tag;
        {
            let known = self.known_recipients();
            if stored.is_some() && stored == known.e_tag {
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
            entries.push(self.read(&file.location).await?);
        }

        Ok(entries)
    }

    async fn read(&self, path: &Path) -> Result<Entry<S>, Error> {
        let file = match self.storage.get(path).await {
            Ok(result) => result.bytes().await?,
            Err(object_store::Error::NotFound { .. }) => return Err(Error::NotFound),
            Err(error) => return Err(error.into()),
        };
        let entry: Entry<S> = unseal(&self.server_key, &file)?;

        // Who can write to the storage can move a file. An entry counts only
        // at the path that its own site and id give.
        let own_path = self.entry_path(&entry.site, &entry.id).ok();
        if own_path.as_ref() != Some(path) {
            let reason = format!("{path} holds the entry of another path");
            return Err(Error::InvalidFile(reason));
        }

        Ok(entry)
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
    let e_tag = result.meta.e_tag.clone();
    let meta: Meta = unseal(server_key, &result.bytes().await?)?;

    let list = meta
        .recipients
        .iter()
        .map(|text| text.parse())
        .collect::<Result<_, _>>()
        .map_err(|reason: &str| Error::InvalidFile(reason.to_owned()))?;

    Ok((meta, Recipients { list, e_tag }))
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

    let versioned: Versioned<T> = serde_json::from_slice(&json)?;
    if versioned.version != VERSION {
        let reason = format!("version {} is not known", versioned.version);
        return Err(Error::InvalidFile(reason));
    }

    Ok(versioned.content)
}
