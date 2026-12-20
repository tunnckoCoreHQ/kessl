//! What the clients of kessl share: the address of a server, the HTTP that reaches it, and the
//! pairing with the server.
//!
//! A server listens on the socket of its vault, for the clients of its own user on the same
//! machine. It listens on a TCP address only when its owner adds one.
//!
//! Every client pairs with a server once, and then it keeps the address of the server and its
//! client token. A client that reaches the server over the socket pairs itself with no code.

mod pairing;
mod socket;

pub use pairing::{Error, Pairing, pair, pair_here, pairing_file, pairing_url};

use std::fmt;
use std::path::PathBuf;

use ureq::Agent;
use ureq::config::Config;

use crate::settings::{Machine, Setting, Source};

// @lat: [[architecture#Contracts#A client and the address of a server]]
/// The address of a server: the socket of its vault, or a TCP address as a URL.
#[derive(Clone)]
pub enum Address {
    Socket(PathBuf),
    Url(String),
}

impl Address {
    /// The address of the server: the TCP address that a flag, a variable, or the config file
    /// gives, else the address of the pairing, else the socket of the vault.
    pub fn of(
        settings: &Machine,
        kept: Option<&(Pairing, PathBuf)>,
    ) -> Result<Self, crate::settings::Error> {
        let paired = kept.and_then(|(pairing, _)| pairing.server.clone());

        // A machine with no runtime folder has no socket, and a pairing still names its server.
        match (settings.get(Setting::Server), paired) {
            (Ok(server), _) if server.source != Source::Default => Ok(Self::Url(server.text)),
            (_, Some(paired)) => Ok(Self::Url(paired)),
            (server, None) => server.and_then(|_| settings.socket()).map(Self::Socket),
        }
    }

    /// The agent that sends the requests of a client to this address.
    pub fn agent(&self, config: Config) -> Agent {
        match self {
            Self::Socket(socket) => socket::agent(config, socket.clone()),
            Self::Url(_) => Agent::new_with_config(config),
        }
    }

    /// The URL of one path of the HTTP API at this address.
    pub fn url(&self, path: &str) -> String {
        match self {
            // HTTP needs a host, and the agent of a socket connects to the socket for every host.
            Self::Socket(_) => format!("http://localhost{path}"),
            Self::Url(url) => format!("{url}{path}"),
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Socket(socket) => write!(formatter, "{}", socket.display()),
            Self::Url(url) => formatter.write_str(url),
        }
    }
}
