//! The server of kessl: the router, the locked and unlocked state, and the paired clients. The
//! target picks the host: on `wasm32-unknown-unknown`, the library holds the startup of the
//! Worker, and on every other target, the pieces of a Linux machine, which the command
//! `kessl server` of the CLI runs.
//!
//! The cargo feature `passkey` adds the passkey logic of `kessl-fido` and the route of the bridge.

mod api;
mod clients;
mod clock;
#[cfg(target_arch = "wasm32")]
mod cloudflare;
#[cfg(not(target_arch = "wasm32"))]
pub mod machine;
#[cfg(not(target_arch = "wasm32"))]
mod pinentry;
mod prompt;
mod server;
#[cfg(feature = "passkey")]
mod session;

pub use clients::Clients;
pub use clock::Clock;
pub use kessl_core::api::{Client, ClientAccess, Paired, PairingCode};
pub use kessl_core::vault::{KeyProtection, check_pin, open_server_key, seal_server_key};
pub use prompt::{Answer, Prompt, Reason};
pub use server::{
    Error, Init, Joined, Opener, Replaced, Server, Via, init, join, replace_server_key,
};
