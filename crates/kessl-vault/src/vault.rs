//! The storage code of the vault: the layout, the file formats, and the slots.
//! Nothing here knows a kind.

use std::{io::Write, marker::PhantomData};

use futures_util::TryStreamExt;
use hmac::{Hmac, KeyInit, Mac};
use object_store::{ObjectMeta, ObjectStoreExt, PutMode, path::Path};
use rand::RngExt;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::Sha256;

use crate::{Error, KeyPair, Secret, Storage, utils::base64_bytes};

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
    storage: Storage,
    server_key: age::pq::Identity,
    site_key: [u8; 32],
    recipients: Vec<age::pq::Recipient>,
    secrets: PhantomData<fn() -> S>,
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
        match written {
            Ok(_) => {}
            Err(object_store::Error::AlreadyExists { .. }) => return Err(Error::VaultExists),
            Err(error) => return Err(error.into()),
        }

        Ok(Self {
            storage,
            server_key: server_key.0.clone(),
            site_key: meta.site_key,
            recipients,
            secrets: PhantomData,
        })
    }

    /// Opens the vault of a storage with its server key.
    pub async fn open(storage: Storage, server_key: &KeyPair) -> Result<Self, Error> {
        let file = match storage.get(&meta_path()).await {
            Ok(result) => result.bytes().await?,
            Err(object_store::Error::NotFound { .. }) => return Err(Error::NoVault),
            Err(error) => return Err(error.into()),
        };
        let meta: Meta = unseal(&server_key.0, &file)?;

        let recipients = meta
            .recipients
            .iter()
            .map(|text| text.parse())
            .collect::<Result<_, _>>()
            .map_err(|reason: &str| Error::InvalidFile(reason.to_owned()))?;

        Ok(Self {
            storage,
            server_key: server_key.0.clone(),
            site_key: meta.site_key,
            recipients,
            secrets: PhantomData,
        })
    }

    /// Writes the file of an entry. An entry with the same site and id is replaced.
    pub async fn put(&self, entry: &Entry<S>) -> Result<(), Error> {
        let path = self.entry_path(&entry.site, &entry.id)?;

        let file = seal(&self.recipients, entry)?;
        self.storage.put(&path, file.into()).await?;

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
        let is_lowercase_hex = id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        if id.is_empty() || !is_lowercase_hex {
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

/// Makes the `age` file of a value: its JSON, encrypted to every recipient.
/// Each recipient is one slot.
fn seal<T: Serialize>(recipients: &[age::pq::Recipient], content: &T) -> Result<Vec<u8>, Error> {
    let versioned = Versioned {
        version: VERSION,
        content,
    };
    let json = serde_json::to_vec(&versioned)?;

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

/// Opens an `age` file with the slot of the server key and reads its JSON.
fn unseal<T: DeserializeOwned>(server_key: &age::pq::Identity, file: &[u8]) -> Result<T, Error> {
    let json = age::decrypt(server_key, file)?;

    let versioned: Versioned<T> = serde_json::from_slice(&json)?;
    if versioned.version != VERSION {
        let reason = format!("version {} is not known", versioned.version);
        return Err(Error::InvalidFile(reason));
    }

    Ok(versioned.content)
}
