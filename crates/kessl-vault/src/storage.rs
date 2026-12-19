use std::sync::Arc;

use object_store::{ObjectStore, prefix::PrefixStore};
use url::Url;

use crate::Error;

/// Where a vault keeps its files.
pub type Storage = Arc<dyn ObjectStore>;

/// Makes a storage from a URL: `file:///folder` is a local folder, `memory:///`
/// is the memory of the process, and `s3://bucket/folder` is a storage with
/// the S3 API, which needs the cargo feature `s3`.
///
/// The options are the settings of the S3 API by their `object_store` names,
/// such as `aws_access_key_id` and `aws_endpoint`. The environment variables
/// of a process fit as they are.
pub fn storage_from_url(
    url: &str,
    options: impl IntoIterator<Item = (String, String)>,
) -> Result<Storage, Error> {
    let url = Url::parse(url)?;
    let (store, folder) = object_store::parse_url_opts(&url, options)?;

    Ok(Arc::new(PrefixStore::new(store, folder)))
}
