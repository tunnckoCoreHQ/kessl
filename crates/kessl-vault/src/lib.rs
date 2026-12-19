//! The vault of kessl: entries, kinds, slots, and the storage layout.

mod error;
mod generator;
mod keys;
mod secret;
mod storage;
mod uses;
mod utils;
mod vault;

pub use error::Error;
pub use generator::{CharacterSet, Recipe, generate};
pub use keys::KeyPair;
pub use secret::{Algorithm, Secret};
pub use storage::{Storage, storage_from_url};
pub use vault::{Entry, Vault};
