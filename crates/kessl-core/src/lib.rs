//! The core of kessl: the vault, the settings, and what the clients share.
//!
//! - [`vault`] keeps each entry as one `age` file in a storage. It builds for
//!   `wasm32-unknown-unknown`.
//! - [`settings`] holds the names of the settings and the order of the places that give a value.
//!   It builds for `wasm32-unknown-unknown`, and its host of a machine builds only for Unix.
//! - [`api`] holds the bodies of the HTTP API and the pairing URL, for the server and for its
//!   clients. It builds for `wasm32-unknown-unknown`.
//! - [`client`] holds the address of a server, the HTTP that reaches it, and the pairing. It
//!   builds only for Unix.

pub mod api;
#[cfg(unix)]
pub mod client;
pub mod settings;
pub mod vault;
