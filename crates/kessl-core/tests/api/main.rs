//! The tests of the module `api`, in one test binary: each body turns to the JSON on the wire,
//! and that JSON turns back to the same body.

mod answers;
mod errors;
mod pairing_url;
mod requests;

use std::fmt::Debug;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

/// Checks that `body` turns to `json`, and that `json` turns back to `body`.
fn round_trip<T: Serialize + DeserializeOwned + PartialEq + Debug>(body: T, json: Value) {
    assert_eq!(serde_json::to_value(&body).unwrap(), json, "{body:?}");
    assert_eq!(serde_json::from_value::<T>(json).unwrap(), body);
}
