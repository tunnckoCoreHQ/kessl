//! The vault of kessl: entries, kinds, slots, and the storage layout.
//!
//! - [`Vault`] keeps each [`Entry`] as one `age` file in a [`Storage`], with
//!   a slot for the server key and a slot for the recovery key.
//! - [`Secret`] has one variant for each kind. [`Vault::code`] and
//!   [`Vault::derive_key`] are the uses that need no passkey logic.
//! - [`generate`] makes a new random secret from a [`Recipe`].
//! - [`KeyPair`] is a server key, a recovery key, or a service key.
//! - [`Vault::add_service_key`] makes a [`ServiceKey`] for an agent, and
//!   [`Vault::open_with_service_key`] opens the vault with it alone.
//! - [`Clients`] keeps the paired clients beside the vault, with no server key.
//! - [`replace_server_key`] gives the vault a new server key.
//! - [`seal_server_key`] seals a server key for its host with a [`KeyProtection`],
//!   and with the PIN when the vault has one. [`open_server_key`] and
//!   [`UnsealedServerKey`] open it again.
//!
//! The module takes the current time from its caller. It has no HTTP and no
//! process calls.

// @lat: [[storage#The layout]]

mod clients;
mod error;
mod generator;
mod keys;
mod layout;
mod secret;
mod server_key;
mod service_keys;
mod storage;
mod uses;
mod utils;

pub use clients::{Client, ClientAccess, Clients, Paired, PairingCode};
pub use error::Error;
pub use generator::{CharacterSet, Recipe, generate};
pub use keys::KeyPair;
pub use layout::{Entry, Vault, replace_server_key};
pub use secret::{Algorithm, Secret};
pub use server_key::{
    KeyProtection, UnsealedServerKey, check_pin, open_server_key, seal_server_key,
};
pub use service_keys::{Access, ServiceKey};
pub use storage::{Storage, storage_from_url};
pub use uses::check_secret;
