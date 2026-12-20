//! The server of kessl: the router, the locked and unlocked state, the paired clients, and the
//! passkey logic.

mod api;
mod clients;
mod clock;
pub mod passkey;
mod prompt;
mod protection;
mod server;
mod session;

pub use clients::{Client, ClientAccess, Clients, Paired, PairingCode};
pub use clock::Clock;
pub use prompt::{Answer, Prompt};
pub use protection::KeyProtection;
pub use server::{
    Error, Init, Joined, Opener, Replaced, Server, Via, check_pin, init, join, open_server_key,
    replace_server_key, seal_server_key,
};
