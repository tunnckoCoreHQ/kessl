//! The storage of a Worker: an R2 bucket through its binding.

use std::fmt;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::DateTime;
use futures_util::stream::{self, BoxStream};
use futures_util::{StreamExt, TryStreamExt};
use object_store::path::Path;
use object_store::{
    Attributes, CopyOptions, Error, GetOptions, GetResult, GetResultPayload, ListResult,
    MultipartUpload, ObjectMeta, ObjectStore, PutMode, PutMultipartOptions, PutOptions, PutPayload,
    PutResult, Result,
};
use worker::send::{SendFuture, SendWrapper};
use worker::{Bucket, Conditional, Object};

const STORE: &str = "R2";

// @lat: [[webassembly#The storage on this target]]
/// An R2 bucket as a storage of the vault.
///
/// It has the operations that the vault uses: get, put, put only when absent, put only when
/// the file is still the one that the writer read, head, delete, and list. The binding is a
/// value of JavaScript, which is not `Send`. A Worker has one thread, so the `Send` helpers of
/// `worker` wrap the binding and every future that uses it.
#[derive(Debug)]
pub(crate) struct R2Storage(SendWrapper<Bucket>);

impl R2Storage {
    pub(crate) fn new(bucket: Bucket) -> Self {
        Self(SendWrapper::new(bucket))
    }
}

impl fmt::Display for R2Storage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(STORE)
    }
}

#[async_trait]
impl ObjectStore for R2Storage {
    async fn put_opts(
        &self,
        location: &Path,
        payload: PutPayload,
        options: PutOptions,
    ) -> Result<PutResult> {
        let is_update = matches!(options.mode, PutMode::Update(_));
        let put = self.0.put(location.as_ref(), Bytes::from(payload).to_vec());
        let put = match options.mode {
            PutMode::Overwrite => put,
            PutMode::Create => put.only_if(Conditional {
                etag_does_not_match: Some("*".to_owned()),
                ..Conditional::default()
            }),
            PutMode::Update(read) => put.only_if(Conditional {
                etag_matches: Some(read.e_tag.clone().ok_or_else(|| no_tag(location))?),
                ..Conditional::default()
            }),
        };

        // R2 gives no object when the condition of a put does not hold.
        let Some(stored) = SendFuture::new(put.execute()).await.map_err(failed)? else {
            if is_update {
                return Err(Error::Precondition {
                    path: location.to_string(),
                    source: "another writer changed the file".into(),
                });
            }

            return Err(Error::AlreadyExists {
                path: location.to_string(),
                source: "the bucket holds this file".into(),
            });
        };

        Ok(PutResult {
            e_tag: Some(stored.etag()),
            version: None,
            extensions: Default::default(),
        })
    }

    async fn put_multipart_opts(
        &self,
        _: &Path,
        _: PutMultipartOptions,
    ) -> Result<Box<dyn MultipartUpload>> {
        Err(not_implemented("put_multipart_opts"))
    }

    async fn get_opts(&self, location: &Path, options: GetOptions) -> Result<GetResult> {
        let GetOptions {
            if_match: None,
            if_none_match: None,
            if_modified_since: None,
            if_unmodified_since: None,
            range: None,
            version: None,
            head,
            extensions: _,
        } = options
        else {
            return Err(not_implemented("get_opts with a condition or a range"));
        };

        let (meta, content) = SendFuture::new(self.read(location, head)).await?;

        Ok(GetResult {
            payload: GetResultPayload::Stream(stream::iter([Ok(content)]).boxed()),
            range: 0..meta.size,
            meta,
            attributes: Attributes::default(),
            extensions: Default::default(),
        })
    }

    fn delete_stream(
        &self,
        locations: BoxStream<'static, Result<Path>>,
    ) -> BoxStream<'static, Result<Path>> {
        let bucket = self.0.clone();

        locations
            .and_then(move |location| {
                let bucket = bucket.clone();

                SendFuture::new(async move {
                    bucket.delete(location.as_ref()).await.map_err(failed)?;

                    Ok(location)
                })
            })
            .boxed()
    }

    fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, Result<ObjectMeta>> {
        let bucket = self.0.clone();
        // A prefix of `object_store` is a folder. A prefix of R2 is the start of a key, so
        // `vault/ab` would also list the folder `vault/abc`.
        let prefix = prefix
            .filter(|folder| !folder.as_ref().is_empty())
            .map(|folder| format!("{folder}/"));

        stream::once(SendFuture::new(list_all(bucket, prefix)))
            .map_ok(|files| stream::iter(files.into_iter().map(Ok)))
            .try_flatten()
            .boxed()
    }

    async fn list_with_delimiter(&self, _: Option<&Path>) -> Result<ListResult> {
        Err(not_implemented("list_with_delimiter"))
    }

    async fn copy_opts(&self, _: &Path, _: &Path, _: CopyOptions) -> Result<()> {
        Err(not_implemented("copy_opts"))
    }
}

impl R2Storage {
    /// Reads one file: what the bucket knows of it, and its content. A head reads no content.
    async fn read(&self, location: &Path, head: bool) -> Result<(ObjectMeta, Bytes)> {
        let key = location.as_ref();
        let object = match head {
            true => self.0.head(key).await,
            false => self.0.get(key).execute().await,
        };
        let Some(object) = object.map_err(failed)? else {
            return Err(Error::NotFound {
                path: location.to_string(),
                source: "the bucket holds no such file".into(),
            });
        };

        let content = match object.body() {
            Some(body) => Bytes::from(body.bytes().await.map_err(failed)?),
            None => Bytes::new(),
        };

        Ok((meta_of(&object)?, content))
    }
}

/// Every file of the bucket under a prefix. R2 lists 1000 files at most in one call, and gives a
/// cursor for the rest.
async fn list_all(bucket: SendWrapper<Bucket>, prefix: Option<String>) -> Result<Vec<ObjectMeta>> {
    let mut files = Vec::new();
    let mut cursor = None;

    loop {
        let mut call = bucket.list();
        if let Some(prefix) = &prefix {
            call = call.prefix(prefix);
        }
        if let Some(cursor) = cursor {
            call = call.cursor(cursor);
        }
        let page = call.execute().await.map_err(failed)?;

        for object in page.objects() {
            files.push(meta_of(&object)?);
        }
        cursor = page.cursor().filter(|_| page.truncated());
        if cursor.is_none() {
            return Ok(files);
        }
    }
}

fn meta_of(object: &Object) -> Result<ObjectMeta> {
    let uploaded = object.uploaded().as_millis() as i64;

    Ok(ObjectMeta {
        location: Path::parse(object.key())?,
        last_modified: DateTime::from_timestamp_millis(uploaded).unwrap_or_default(),
        size: object.size(),
        e_tag: Some(object.etag()),
        version: None,
    })
}

fn failed(error: worker::Error) -> Error {
    Error::Generic {
        store: STORE,
        source: error.to_string().into(),
    }
}

fn no_tag(location: &Path) -> Error {
    Error::Generic {
        store: STORE,
        source: format!("the write of the changed file {location} needs its tag").into(),
    }
}

fn not_implemented(operation: &str) -> Error {
    Error::NotImplemented {
        operation: operation.to_owned(),
        implementer: STORE.to_owned(),
    }
}
