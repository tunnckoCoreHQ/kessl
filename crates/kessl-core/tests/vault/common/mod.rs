#![allow(dead_code)]

use kessl_core::vault::{KeyPair, Storage, storage_from_url};
use object_store::{ObjectStoreExt, path::Path};
use tempfile::TempDir;

/// The two storages that every test of the vault runs against: a temp folder
/// and the in-memory storage.
pub fn storages(folder: &TempDir) -> [Storage; 2] {
    let folder_url = format!("file://{}", folder.path().display());

    [
        storage_from_url(&folder_url, []).unwrap(),
        storage_from_url("memory:///", []).unwrap(),
    ]
}

/// The public text of a key pair, taken from `age` and not from kessl.
pub fn recipient(key_pair: &KeyPair) -> String {
    age_identity(key_pair).to_public().to_string()
}

/// Opens a file of the storage with one key pair through plain `age`.
pub async fn open_with_age(storage: &Storage, path: &str, key_pair: &KeyPair) -> serde_json::Value {
    let file = read(storage, path).await;
    let plaintext = age::decrypt(&age_identity(key_pair), &file).unwrap();

    serde_json::from_slice(&plaintext).unwrap()
}

pub async fn read(storage: &Storage, path: &str) -> Vec<u8> {
    let result = storage.get(&Path::from(path)).await.unwrap();

    result.bytes().await.unwrap().to_vec()
}

fn age_identity(key_pair: &KeyPair) -> age::pq::Identity {
    key_pair.to_text().parse().unwrap()
}

/// Every path of the storage, as the storage shows it.
pub async fn paths(storage: &Storage) -> Vec<String> {
    use futures_util::TryStreamExt;

    let files: Vec<_> = storage.list(None).try_collect().await.unwrap();

    files
        .into_iter()
        .map(|file| file.location.to_string())
        .collect()
}

/// One secret of every kind. A new kind does not compile here until it has
/// a secret in this list.
pub fn secret_of_every_kind() -> Vec<kessl_core::vault::Secret> {
    use kessl_core::vault::{Algorithm, Secret};

    let secrets = vec![
        Secret::Note {
            text: "the spare key is under the mat".to_owned(),
        },
        Secret::ApiKey {
            key: "sk-live-123".to_owned(),
        },
        Secret::Password {
            username: Some("alice".to_owned()),
            password: "correct horse".to_owned(),
        },
        Secret::Totp {
            key: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_owned(),
            digits: 6,
            period: 30,
            algorithm: Algorithm::Sha1,
        },
        Secret::Hotp {
            key: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_owned(),
            digits: 6,
            counter: 0,
            algorithm: Algorithm::Sha1,
        },
        Secret::Passkey {
            credential: vec![0xa1, 0x01, 0x02, 0xff],
        },
        Secret::Seed { seed: [7; 32] },
    ];

    for secret in &secrets {
        match secret {
            Secret::Note { .. }
            | Secret::ApiKey { .. }
            | Secret::Password { .. }
            | Secret::Totp { .. }
            | Secret::Hotp { .. }
            | Secret::Passkey { .. }
            | Secret::Seed { .. } => {}
        }
    }

    secrets
}

/// A storage that runs the work of another writer once: right before the first write of a
/// file that is not `meta.age`. So a test puts a change between a look of a vault at the
/// storage and its write.
pub fn interrupted(
    storage: Storage,
    other_writer: impl Future<Output = ()> + Send + 'static,
) -> Storage {
    std::sync::Arc::new(interrupted::Interrupted {
        storage,
        other_writer: std::sync::Mutex::new(Some(Box::pin(other_writer))),
        gives_tags: true,
        after: false,
    })
}

/// A storage that runs the work of another writer once: right after the first write of a
/// file that is not `meta.age`. So a test puts a change between a write of a vault and its
/// next look at the storage.
pub fn interrupted_after(
    storage: Storage,
    other_writer: impl Future<Output = ()> + Send + 'static,
) -> Storage {
    std::sync::Arc::new(interrupted::Interrupted {
        storage,
        other_writer: std::sync::Mutex::new(Some(Box::pin(other_writer))),
        gives_tags: true,
        after: true,
    })
}

/// A storage that gives no tag for a file, as a storage with the S3 API can.
pub fn without_tags(storage: Storage) -> Storage {
    std::sync::Arc::new(interrupted::Interrupted {
        storage,
        other_writer: std::sync::Mutex::new(None),
        gives_tags: false,
        after: false,
    })
}

mod interrupted {
    use std::fmt;
    use std::sync::Mutex;

    use futures_util::future::BoxFuture;
    use futures_util::stream::BoxStream;
    use kessl_core::vault::Storage;
    use object_store::path::Path;
    use object_store::{
        CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore,
        PutMultipartOptions, PutOptions, PutPayload, PutResult, Result,
    };

    pub struct Interrupted {
        pub storage: Storage,
        pub other_writer: Mutex<Option<BoxFuture<'static, ()>>>,
        pub gives_tags: bool,
        /// The other writer runs after the write, and not before it.
        pub after: bool,
    }

    impl fmt::Debug for Interrupted {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "Interrupted({:?})", self.storage)
        }
    }

    impl fmt::Display for Interrupted {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "Interrupted({})", self.storage)
        }
    }

    #[async_trait::async_trait]
    impl ObjectStore for Interrupted {
        async fn put_opts(
            &self,
            location: &Path,
            payload: PutPayload,
            opts: PutOptions,
        ) -> Result<PutResult> {
            let other_writer = match location.as_ref() {
                "vault/meta.age" => None,
                _ => self.other_writer.lock().unwrap().take(),
            };
            let (before, after) = match self.after {
                true => (None, other_writer),
                false => (other_writer, None),
            };
            if let Some(other_writer) = before {
                other_writer.await;
            }

            let mut written = self.storage.put_opts(location, payload, opts).await?;
            if let Some(other_writer) = after {
                other_writer.await;
            }
            if !self.gives_tags {
                written.e_tag = None;
            }

            Ok(written)
        }

        async fn put_multipart_opts(
            &self,
            location: &Path,
            opts: PutMultipartOptions,
        ) -> Result<Box<dyn MultipartUpload>> {
            self.storage.put_multipart_opts(location, opts).await
        }

        async fn get_opts(&self, location: &Path, options: GetOptions) -> Result<GetResult> {
            let mut result = self.storage.get_opts(location, options).await?;
            if !self.gives_tags {
                result.meta.e_tag = None;
            }

            Ok(result)
        }

        fn delete_stream(
            &self,
            locations: BoxStream<'static, Result<Path>>,
        ) -> BoxStream<'static, Result<Path>> {
            self.storage.delete_stream(locations)
        }

        fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, Result<ObjectMeta>> {
            self.storage.list(prefix)
        }

        async fn list_with_delimiter(&self, prefix: Option<&Path>) -> Result<ListResult> {
            self.storage.list_with_delimiter(prefix).await
        }

        async fn copy_opts(&self, from: &Path, to: &Path, options: CopyOptions) -> Result<()> {
            self.storage.copy_opts(from, to, options).await
        }
    }
}

/// True when one key pair opens a file of the storage through plain `age`.
pub async fn opens(storage: &Storage, path: &str, key_pair: &KeyPair) -> bool {
    let file = read(storage, path).await;

    age::decrypt(&age_identity(key_pair), &file).is_ok()
}

/// A storage that takes a number of writes and refuses every write after them, as a storage
/// does when a run stops halfway.
#[derive(Debug)]
pub struct StopsAfter {
    storage: Storage,
    writes_left: std::sync::atomic::AtomicUsize,
}

impl StopsAfter {
    pub fn writes(writes: usize, storage: &Storage) -> Storage {
        std::sync::Arc::new(Self {
            storage: storage.clone(),
            writes_left: writes.into(),
        })
    }
}

impl std::fmt::Display for StopsAfter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "StopsAfter({})", self.storage)
    }
}

#[async_trait::async_trait]
impl object_store::ObjectStore for StopsAfter {
    async fn put_opts(
        &self,
        location: &Path,
        payload: object_store::PutPayload,
        options: object_store::PutOptions,
    ) -> object_store::Result<object_store::PutResult> {
        use std::sync::atomic::Ordering::SeqCst;

        let taken = self
            .writes_left
            .try_update(SeqCst, SeqCst, |left| left.checked_sub(1));
        if taken.is_err() {
            return Err(object_store::Error::Generic {
                store: "StopsAfter",
                source: "the storage takes no more writes".into(),
            });
        }

        self.storage.put_opts(location, payload, options).await
    }

    async fn put_multipart_opts(
        &self,
        location: &Path,
        options: object_store::PutMultipartOptions,
    ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
        self.storage.put_multipart_opts(location, options).await
    }

    async fn get_opts(
        &self,
        location: &Path,
        options: object_store::GetOptions,
    ) -> object_store::Result<object_store::GetResult> {
        self.storage.get_opts(location, options).await
    }

    fn delete_stream(
        &self,
        locations: futures_util::stream::BoxStream<'static, object_store::Result<Path>>,
    ) -> futures_util::stream::BoxStream<'static, object_store::Result<Path>> {
        self.storage.delete_stream(locations)
    }

    fn list(
        &self,
        prefix: Option<&Path>,
    ) -> futures_util::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
    {
        self.storage.list(prefix)
    }

    async fn list_with_delimiter(
        &self,
        prefix: Option<&Path>,
    ) -> object_store::Result<object_store::ListResult> {
        self.storage.list_with_delimiter(prefix).await
    }

    async fn copy_opts(
        &self,
        from: &Path,
        to: &Path,
        options: object_store::CopyOptions,
    ) -> object_store::Result<()> {
        self.storage.copy_opts(from, to, options).await
    }
}
