use std::sync::Arc;

use object_store::{ObjectStore, prefix::PrefixStore};
use url::Url;

use crate::vault::Error;

/// Where a vault keeps its files.
///
/// The vault writes a file only when the storage still holds the file that it read. So a
/// storage must take a put with `PutMode::Create` and with `PutMode::Update`, and it must give
/// a tag or a version for each file.
pub type Storage = Arc<dyn ObjectStore>;

// @lat: [[storage#The layout]]
/// Makes a storage from a URL: `file:///folder` is a local folder, `memory:///` is the memory
/// of the process, and `s3://bucket/folder` is a storage with the S3 API, which needs the cargo
/// feature `s3`.
///
/// The options are the settings of the S3 API by their `object_store` names,
/// such as `aws_access_key_id` and `aws_endpoint`. The environment variables
/// of a process fit as they are.
pub fn storage_from_url(
    url: &str,
    options: impl IntoIterator<Item = (String, String)>,
) -> Result<Storage, Error> {
    let url = Url::parse(url)?;
    let (root, folder) = object_store::parse_url_opts(&url, options)?;
    let files = PrefixStore::new(root, folder);

    #[cfg(unix)]
    if let ("file", Ok(path)) = (url.scheme(), url.to_file_path()) {
        let files = Arc::new(files);
        return Ok(Arc::new(folder::Folder { files, path }));
    }

    Ok(Arc::new(files))
}

/// The local folder, which needs a lock for the write that `object_store` does not have for it.
#[cfg(unix)]
mod folder {
    use std::fs::{self, File, TryLockError};
    use std::future::poll_fn;
    use std::io;
    use std::path::{self as fs_path, PathBuf};
    use std::sync::Arc;
    use std::task::Poll;
    use std::time::Duration;

    use futures_util::stream::{BoxStream, StreamExt, TryStreamExt};
    use object_store::path::Path;
    use object_store::prefix::PrefixStore;
    use object_store::{
        CopyOptions, Error, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta,
        ObjectStore, ObjectStoreExt, PutMode, PutMultipartOptions, PutOptions, PutPayload,
        PutResult, Result,
    };

    // @lat: [[storage#Two writers]]
    /// A local folder that writes a file only when it is still the one that the writer read.
    #[derive(Debug)]
    pub(super) struct Folder {
        pub(super) files: Arc<PrefixStore<Box<dyn ObjectStore>>>,
        pub(super) path: PathBuf,
    }

    /// Takes the lock of a folder. The lock ends when the file that this gives is dropped.
    ///
    /// It asks again and again, and lets the other tasks of the thread run in between. A wait
    /// that blocks the thread would stop the task that holds the lock on the same thread.
    async fn lock(path: &fs_path::Path) -> io::Result<File> {
        fs::create_dir_all(path)?;
        let folder = File::open(path)?;

        loop {
            match folder.try_lock() {
                Ok(()) => return Ok(folder),
                Err(TryLockError::WouldBlock) => yield_now().await,
                Err(TryLockError::Error(error)) => return Err(error),
            }
        }
    }

    impl Folder {
        /// Gives a file that took the place of another a later time than the one before it.
        ///
        /// The tag of a file is its inode, its time, and its size. Two writes in one tick of
        /// the clock can give the same three to two files, and then a writer takes the second
        /// one for the file that it read.
        fn set_later_time(
            &self,
            location: &Path,
            replaced: Option<fs::Metadata>,
        ) -> io::Result<()> {
            let Some(replaced) = replaced else {
                return Ok(());
            };

            let file = File::options()
                .write(true)
                .open(self.path.join(location.as_ref()))?;
            // A file system that keeps whole seconds rounds the later microsecond back, so the
            // file then gets the next second.
            let replaced = replaced.modified()?;
            for later in [Duration::from_micros(1), Duration::from_secs(1)] {
                if file.metadata()?.modified()? > replaced {
                    break;
                }
                file.set_modified(replaced + later)?;
            }

            Ok(())
        }
    }

    /// Lets the other tasks of the thread run once.
    async fn yield_now() {
        let mut yielded = false;

        poll_fn(|context| {
            if yielded {
                return Poll::Ready(());
            }

            yielded = true;
            context.waker().wake_by_ref();
            Poll::Pending
        })
        .await
    }

    fn failed(error: io::Error) -> Error {
        Error::Generic {
            store: "Folder",
            source: Box::new(error),
        }
    }

    impl std::fmt::Display for Folder {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "Folder({})", self.path.display())
        }
    }

    #[async_trait::async_trait]
    impl ObjectStore for Folder {
        async fn put_opts(
            &self,
            location: &Path,
            payload: PutPayload,
            mut opts: PutOptions,
        ) -> Result<PutResult> {
            let _lock = lock(&self.path).await.map_err(failed)?;

            let replaced = fs::metadata(self.path.join(location.as_ref())).ok();
            if let PutMode::Update(read) = &opts.mode {
                let stored = match self.files.head(location).await {
                    Ok(stored) => stored.e_tag,
                    Err(Error::NotFound { .. }) => None,
                    Err(error) => return Err(error),
                };
                if read.e_tag.is_none() {
                    return Err(Error::Generic {
                        store: "Folder",
                        source: "the write of a changed file needs the tag of the file that the writer read".into(),
                    });
                }
                if stored != read.e_tag {
                    return Err(Error::Precondition {
                        path: location.to_string(),
                        source: "another writer changed the file".into(),
                    });
                }

                opts.mode = PutMode::Overwrite;
            }

            let mut written = self.files.put_opts(location, payload, opts).await?;
            self.set_later_time(location, replaced).map_err(failed)?;
            written.e_tag = self.files.head(location).await?.e_tag;

            Ok(written)
        }

        async fn put_multipart_opts(
            &self,
            location: &Path,
            opts: PutMultipartOptions,
        ) -> Result<Box<dyn MultipartUpload>> {
            self.files.put_multipart_opts(location, opts).await
        }

        async fn get_opts(&self, location: &Path, options: GetOptions) -> Result<GetResult> {
            self.files.get_opts(location, options).await
        }

        fn delete_stream(
            &self,
            locations: BoxStream<'static, Result<Path>>,
        ) -> BoxStream<'static, Result<Path>> {
            let (files, path) = (self.files.clone(), self.path.clone());

            locations
                .and_then(move |location| {
                    let (files, path) = (files.clone(), path.clone());
                    async move {
                        let _lock = lock(&path).await.map_err(failed)?;
                        files.delete(&location).await?;

                        Ok(location)
                    }
                })
                .boxed()
        }

        fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, Result<ObjectMeta>> {
            self.files.list(prefix)
        }

        async fn list_with_delimiter(&self, prefix: Option<&Path>) -> Result<ListResult> {
            self.files.list_with_delimiter(prefix).await
        }

        async fn copy_opts(&self, from: &Path, to: &Path, options: CopyOptions) -> Result<()> {
            self.files.copy_opts(from, to, options).await
        }
    }
}
