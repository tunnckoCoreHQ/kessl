//! The server of kessl: the router, the locked and unlocked state, the paired clients, and the
//! passkey logic. On `wasm32-unknown-unknown`, it also holds the startup of the Worker.

mod api;
mod clients;
mod clock;
#[cfg(target_arch = "wasm32")]
mod cloudflare;
pub mod passkey;
mod prompt;
mod protection;
mod server;
mod session;

pub use clients::{Client, ClientAccess, Clients, Paired, PairingCode};
pub use clock::Clock;
pub use prompt::{Answer, Prompt, Reason};
pub use protection::KeyProtection;
pub use server::{
    Error, Init, Joined, Opener, Replaced, Server, Via, check_pin, init, join, open_server_key,
    replace_server_key, seal_server_key,
};
