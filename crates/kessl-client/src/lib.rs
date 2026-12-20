//! What the clients of kessl share: the address of a server, and the HTTP that reaches it.
//!
//! A server listens on the socket of its vault, for the clients of its own user on the same
//! machine. It listens on a TCP address only when its owner adds one.

mod socket;

use std::fmt;
use std::path::PathBuf;

use kessl_settings::{Machine, Setting, Source};
use ureq::Agent;
use ureq::config::Config;

/// The address of a server: the socket of its vault, or a TCP address as a URL.
#[derive(Clone)]
pub enum Address {
    Socket(PathBuf),
    Url(String),
}

impl Address {
    /// The address of the server that the settings give: the TCP address of the setting
    /// `server`, or else the socket of the vault.
    pub fn of(settings: &Machine) -> Result<Self, kessl_settings::Error> {
        let server = settings.get(Setting::Server)?;

        match server.source {
            Source::Default => settings.socket().map(Self::Socket),
            _ => Ok(Self::Url(server.text)),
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
