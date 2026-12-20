//! The copy of a vault between two storages: each file goes both ways, and of two files of one
//! entry the newer one wins.

use std::collections::BTreeSet;

use futures_util::TryStreamExt;
use object_store::{ObjectMeta, ObjectStoreExt, UpdateVersion, path::Path};
use serde::{Serialize, de::DeserializeOwned};

use super::{FOLDER, Vault, meta_path, read_json, read_meta, version_of, write};
use crate::vault::{Error, KeyPair, Storage};

/// What a copy between two storages moved.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Copied {
    /// The files that went from the storage of the vault to the other storage.
    pub to_other: usize,
    /// The files that came from the other storage to the storage of the vault.
    pub from_other: usize,
}

/// Which way a file went.
enum Moved {
    Nothing,
    ToOther,
    FromOther,
}

/// A file at the path of an entry, as one storage holds it.
struct File {
    bytes: Vec<u8>,
    read: UpdateVersion,
}

/// A file at the path of an entry, opened: what it holds without its version, and its rank.
struct Content {
    value: serde_json::Value,
    rank: (u64, bool, Vec<u8>),
}

impl<S: Serialize + DeserializeOwned> Vault<S> {
    /// Copies the files of the vault both ways between its storage and another storage, so the
    /// two hold the same files.
    ///
    /// - A storage with no vault gets `meta.age` first. A storage with another vault gives
    ///   [`Error::OtherVault`], and one with no slot for the server key gives [`Error::NoSlot`].
    /// - Both storages must list the same recipients, else the copy gives
    ///   [`Error::OtherRecipients`] and changes no file. The copy changes no list: a list
    ///   that it joined would give a slot back to a server key that a new server key replaced.
    /// - A file that only one storage holds goes to the other one. Of two files at one path, the
    ///   one with the later time inside wins: `updated` of an entry, `deleted` of a delete mark.
    ///   A mark wins over an entry of the same time. A passkey goes as every other entry does.
    /// - Each write is conditional. When a server writes a path during the copy, the copy reads
    ///   that path again and decides again.
    pub async fn copy_with(&self, other: &Storage) -> Result<Copied, Error> {
        let other = self.vault_on(other).await?;
        self.check_recipients(&other).await?;

        let mut paths = self.entry_paths().await?;
        paths.extend(other.entry_paths().await?);

        let mut copied = Copied::default();
        for path in &paths {
            match self.copy_path(&other, path).await? {
                Moved::Nothing => {}
                Moved::ToOther => copied.to_other += 1,
                Moved::FromOther => copied.from_other += 1,
            }
        }

        Ok(copied)
    }

    /// The vault on another storage, opened with the same server key. A storage with no vault
    /// gets a copy of `meta.age` first.
    async fn vault_on(&self, storage: &Storage) -> Result<Vault<S>, Error> {
        loop {
            match read_meta(storage, &self.server_key).await {
                Ok((meta, _)) if meta.site_key != self.site_key => return Err(Error::OtherVault),
                Ok(_) => {
                    return Vault::open(storage.clone(), &KeyPair(self.server_key.clone())).await;
                }
                Err(Error::Decrypt(age::DecryptError::NoMatchingKeys)) => {
                    return Err(Error::NoSlot);
                }
                Err(Error::NoVault) => {}
                Err(error) => return Err(error),
            }

            let meta = self.storage.get(&meta_path()).await?.bytes().await?;
            match write(storage, &meta_path(), meta.to_vec(), None).await {
                Err(Error::Exists) => continue,
                written => written?,
            };
        }
    }

    /// Stops the copy when the two storages list other recipients.
    async fn check_recipients(&self, other: &Vault<S>) -> Result<(), Error> {
        let ours = self.recipients().await?;
        let theirs = other.recipients().await?;

        let only_in = |list: &[age::pq::Recipient], not_in: &[age::pq::Recipient]| -> Vec<String> {
            list.iter()
                .filter(|recipient| !not_in.contains(recipient))
                .map(ToString::to_string)
                .collect()
        };
        let only_ours = only_in(&ours, &theirs);
        let only_theirs = only_in(&theirs, &ours);
        if only_ours.is_empty() && only_theirs.is_empty() {
            return Ok(());
        }

        Err(Error::OtherRecipients {
            only_ours,
            only_theirs,
        })
    }

    /// The path of every file of an entry or of a delete mark.
    async fn entry_paths(&self) -> Result<BTreeSet<Path>, Error> {
        let folder = Path::from(FOLDER);
        let files: Vec<ObjectMeta> = self.storage.list(Some(&folder)).try_collect().await?;

        let paths = files
            .into_iter()
            .map(|file| file.location)
            .filter(|path| *path != meta_path())
            .collect();

        Ok(paths)
    }

    /// Makes one path hold the same entry or mark on both storages, and says which way it went.
    ///
    /// The winner is sealed again for the recipients of the storage that takes it, so the file
    /// that a storage gets has a slot for each recipient of that storage.
    async fn copy_path(&self, other: &Vault<S>, path: &Path) -> Result<Moved, Error> {
        loop {
            let ours = self.file_at(path).await?;
            let theirs = other.file_at(path).await?;
            if let (Some(ours), Some(theirs)) = (&ours, &theirs)
                && ours.bytes == theirs.bytes
            {
                return Ok(Moved::Nothing);
            }

            let our_content = ours.as_ref().map(|file| self.open_file(path, file));
            let their_content = theirs.as_ref().map(|file| self.open_file(path, file));
            let our_read = ours.map(|file| file.read);
            let their_read = theirs.map(|file| file.read);

            let (moved, winner, to, replaced) =
                match (our_content.transpose()?, their_content.transpose()?) {
                    (None, None) => return Ok(Moved::Nothing),
                    (Some(ours), Some(theirs)) if ours.value == theirs.value => {
                        return Ok(Moved::Nothing);
                    }
                    (Some(ours), None) => (Moved::ToOther, ours, other, None),
                    (None, Some(theirs)) => (Moved::FromOther, theirs, self, None),
                    (Some(ours), Some(theirs)) if ours.rank > theirs.rank => {
                        (Moved::ToOther, ours, other, their_read)
                    }
                    (Some(_), Some(theirs)) => (Moved::FromOther, theirs, self, our_read),
                };

            match to.write_sealed(path, &winner.value, replaced).await {
                Err(Error::Exists | Error::Changed) => continue,
                written => written?,
            };

            return Ok(moved);
        }
    }

    async fn file_at(&self, path: &Path) -> Result<Option<File>, Error> {
        let result = match self.storage.get(path).await {
            Ok(result) => result,
            Err(object_store::Error::NotFound { .. }) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let read = version_of(&result.meta);
        let bytes = result.bytes().await?.to_vec();

        Ok(Some(File { bytes, read }))
    }

    /// Opens a file at a path of the vault, and ranks it: the later time inside wins, a mark
    /// wins over an entry of the same time, and the JSON decides the rest, so both ways decide
    /// the same. A file that the server key cannot open stops the copy.
    fn open_file(&self, path: &Path, file: &File) -> Result<Content, Error> {
        let (head, json) = self.head_of(path, &file.bytes)?;
        let value: serde_json::Value = read_json(&json)?;

        let time = head.deleted.or(head.updated).unwrap_or_default();
        let rank = (time, head.deleted.is_some(), serde_json::to_vec(&value)?);

        Ok(Content { value, rank })
    }
}
