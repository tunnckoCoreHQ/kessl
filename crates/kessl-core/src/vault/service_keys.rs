//! The service keys of a vault: each one opens the vault for one agent, with no user there.
//!
//! A service key is a key pair. Its file holds the server key, with a slot for the service key
//! and a slot for every recipient of the vault. So the service key alone opens the vault, and an
//! open vault lists the service keys without them.

// @lat: [[storage#The file of a service key]]

use std::fmt;

use age::secrecy::ExposeSecret;
use futures_util::TryStreamExt;
use object_store::{ObjectMeta, ObjectStoreExt, path::Path};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::vault::layout::{seal, unseal};
use crate::vault::utils::is_lowercase_hex;
use crate::vault::{Error, KeyPair, Storage, Vault};

const FOLDER: &str = "service-keys";

/// What a service key gives: `read`, or `write`, which includes `read`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Read,
    Write,
}

impl Access {
    /// True when a service key with this access is good for a request that needs `needed`.
    pub fn includes(self, needed: Access) -> bool {
        self == Access::Write || needed == Access::Read
    }
}

/// The access as JSON writes it: `read` or `write`.
impl fmt::Display for Access {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Read => "read",
            Self::Write => "write",
        })
    }
}

/// A service key as a list shows it: without the key itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceKey {
    /// The lowercase hex of the first 16 bytes of SHA-256 over the public text of the key.
    pub id: String,
    pub name: String,
    pub access: Access,
    /// The seconds since the Unix epoch.
    pub created: u64,
}

/// What the file of a service key holds.
#[derive(Serialize, Deserialize)]
struct Content {
    name: String,
    access: Access,
    created: u64,
    server_key: Zeroizing<String>,
}

impl<S: Serialize + DeserializeOwned> Vault<S> {
    /// Makes a service key and writes its file. The key itself is in no file: the caller shows
    /// it once. `now` is the seconds since the Unix epoch.
    pub async fn add_service_key(
        &self,
        name: &str,
        access: Access,
        now: u64,
    ) -> Result<(ServiceKey, KeyPair), Error> {
        let has_name = |key: &ServiceKey| key.name == name;
        if self.service_keys().await?.iter().any(has_name) {
            return Err(Error::NameTaken);
        }

        let key = KeyPair::generate();
        let id = id_of(&key);
        let content = Content {
            name: name.to_owned(),
            access,
            created: now,
            server_key: Zeroizing::new(self.server_key.to_string().expose_secret().to_owned()),
        };

        let mut recipients = vec![key.0.to_public()];
        recipients.extend(self.recipients().await?.iter().cloned());
        let file = seal(&recipients, &content)?;
        self.storage.put(&path_of(&id), file.into()).await?;

        Ok((listed(id, content), key))
    }

    /// The service keys that the server key of this vault opens, the oldest first.
    ///
    /// A file from before a new server key has no slot for it. Its service key opens nothing
    /// now, so the list leaves it out.
    pub async fn service_keys(&self) -> Result<Vec<ServiceKey>, Error> {
        let folder = Path::from(FOLDER);
        let files: Vec<ObjectMeta> = self.storage.list(Some(&folder)).try_collect().await?;

        let mut keys = Vec::new();
        for file in files {
            let Some(id) = id_in(&file.location) else {
                continue;
            };
            match read(&self.storage, id, &self.server_key).await {
                Ok(content) => keys.push(listed(id.to_owned(), content)),
                Err(Error::NoServiceKey) => {}
                Err(error) => return Err(error),
            }
        }
        keys.sort_by(|one, other| (one.created, &one.name).cmp(&(other.created, &other.name)));

        Ok(keys)
    }

    /// Removes the file of a service key. After that the key opens nothing.
    pub async fn remove_service_key(&self, id: &str) -> Result<(), Error> {
        if !is_lowercase_hex(id) {
            return Err(Error::NoServiceKey);
        }
        let path = path_of(id);

        // A storage with the S3 API deletes a file that is not there without an error.
        match self.storage.head(&path).await {
            Ok(_) => {}
            Err(object_store::Error::NotFound { .. }) => return Err(Error::NoServiceKey),
            Err(error) => return Err(error.into()),
        }
        self.storage.delete(&path).await?;

        Ok(())
    }

    /// Opens the vault of a storage with a service key alone, and says what the key gives.
    ///
    /// It gives `Error::NoServiceKey` for a key with no file, and for a key whose file holds a
    /// server key that the vault no longer has.
    pub async fn open_with_service_key(
        storage: Storage,
        service_key: &KeyPair,
    ) -> Result<(Self, ServiceKey), Error> {
        let id = id_of(service_key);
        let content = read(&storage, &id, &service_key.0).await?;

        let server_key = KeyPair::from_text(&content.server_key)?;
        let vault = Self::open(storage, &server_key)
            .await
            .map_err(no_slot_is_no_service_key)?;

        Ok((vault, listed(id, content)))
    }
}

/// Reads the file of a service key with one of its slots: the service key, or the server key.
async fn read(storage: &Storage, id: &str, key: &age::pq::Identity) -> Result<Content, Error> {
    let file = match storage.get(&path_of(id)).await {
        Ok(result) => result.bytes().await?,
        Err(object_store::Error::NotFound { .. }) => return Err(Error::NoServiceKey),
        Err(error) => return Err(error.into()),
    };

    unseal(key, &file).map_err(no_slot_is_no_service_key)
}

/// A file with no slot for the key is the same as no file: the key is no service key of it.
fn no_slot_is_no_service_key(error: Error) -> Error {
    match error {
        Error::NoSlot | Error::Decrypt(age::DecryptError::NoMatchingKeys) => Error::NoServiceKey,
        other => other,
    }
}

fn listed(id: String, content: Content) -> ServiceKey {
    ServiceKey {
        id,
        name: content.name,
        access: content.access,
        created: content.created,
    }
}

/// The id of a service key names its file, so a request that holds only the key finds the file.
fn id_of(service_key: &KeyPair) -> String {
    let public_text = service_key.0.to_public().to_string();

    hex::encode(&Sha256::digest(public_text)[..16])
}

fn path_of(id: &str) -> Path {
    Path::from_iter([FOLDER, &format!("{id}.age")])
}

/// The id in the path of a file of a service key. Every other file of the folder has none.
fn id_in(path: &Path) -> Option<&str> {
    let id = path.filename()?.strip_suffix(".age")?;

    is_lowercase_hex(id).then_some(id)
}
