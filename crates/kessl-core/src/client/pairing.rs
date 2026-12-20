//! The pairing of a client with a server: the request that sends its pairing code or pairs it
//! over the socket, and the file where the client keeps what pairing gave it.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::api::{self, Pair};
use crate::client::connection::{Request, exchange, json_of};
use crate::client::{Address, Error};
use crate::settings::{Machine, Setting, Source, Value};
use crate::vault::{ClientAccess, Paired};

/// The folder of the pairings under the config home. It is not the folder of a server, so a
/// client needs no server on its machine.
const FOLDER: &str = "kessl-client";

/// What a client keeps of its pairing with a server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pairing {
    /// The address of the server, such as `http://192.168.1.10:7377`. It is `None` for a pairing
    /// over the socket of the vault, which the client then reaches again.
    pub server: Option<String>,
    /// The token of this client. The server keeps only its hash.
    pub token: String,
    pub id: String,
    pub name: String,
    pub access: ClientAccess,
}

impl Pairing {
    /// The pairing that the program of `settings` keeps for the server of its vault, and its
    /// file, or `None` when the program did not pair. A machine that names no home folder keeps
    /// no pairing.
    pub fn kept(settings: &Machine) -> Result<Option<(Self, PathBuf)>, Error> {
        let Ok(file) = pairing_file(settings) else {
            return Ok(None);
        };

        Ok(Self::read(&file)?.map(|pairing| (pairing, file)))
    }

    /// The address of the server as a setting: the value of the setting `server` when a flag, a
    /// variable, or the config file gave it, else the address of a pairing that names one, else
    /// the default: the socket of the vault.
    pub fn server_setting(kept: Option<&(Self, PathBuf)>, setting: Value) -> Value {
        match (&setting.source, kept) {
            (
                Source::Default,
                Some((
                    Self {
                        server: Some(server),
                        ..
                    },
                    file,
                )),
            ) => Value::new(Setting::Server, server, Source::Pairing(file.clone())),
            _ => setting,
        }
    }

    /// The pairing in a file, or `None` when the folder holds no such file.
    pub fn read(file: &Path) -> Result<Option<Self>, Error> {
        let unusable = |reason: String| Error::File {
            path: file.to_owned(),
            reason,
        };

        let text = match fs::read_to_string(file) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(unusable(error.to_string())),
        };
        let pairing = serde_json::from_str(&text).map_err(|error| unusable(error.to_string()))?;

        Ok(Some(pairing))
    }

    /// Writes the pairing to a file that only its user can read, in place of the one before it.
    pub fn write(&self, file: &Path) -> Result<(), Error> {
        self.replace(file).map_err(|error| Error::File {
            path: file.to_owned(),
            reason: error.to_string(),
        })
    }

    fn replace(&self, file: &Path) -> io::Result<()> {
        let folder = file.parent().unwrap_or(Path::new("."));
        let new = file.with_extension("new");
        let json = serde_json::to_string(self).expect("a pairing turns to JSON");

        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(folder)?;
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&new)?
            .write_all(json.as_bytes())?;

        fs::rename(&new, file)
    }
}

/// The file where the program of `settings` keeps its pairing with the server of its vault:
/// `$XDG_CONFIG_HOME/kessl-client/<vault>/<program>.json`, or the same under `$HOME/.config`.
pub fn pairing_file(settings: &Machine) -> Result<PathBuf, Error> {
    let variables = &settings.environment().variables;
    let config_home = match variables
        .get("XDG_CONFIG_HOME")
        .filter(|folder| !folder.is_empty())
    {
        Some(folder) => PathBuf::from(folder),
        None => PathBuf::from(variables.get("HOME").ok_or(Error::NoHome)?).join(".config"),
    };

    Ok(config_home
        .join(FOLDER)
        .join(&settings.vault().text)
        .join(format!("{}.json", settings.program().name())))
}

/// Sends the pairing code of a pairing URL to its server, and gives the pairing that the client
/// keeps. A request that takes longer than `timeout` counts as no answer.
pub fn pair(url: &str, timeout: Duration) -> Result<Pairing, Error> {
    let (address, code) = api::split_pairing_url(url).ok_or(Error::Url)?;
    let address = Address::Url(address.to_owned());

    let body = Pair::Code {
        code: code.to_owned(),
    };
    let paired = send(&address, &body, timeout)?;

    Ok(Pairing {
        server: Some(address.to_string()),
        ..paired
    })
}

/// Pairs a client with the server of its own user, over the socket of the vault, with no pairing
/// code. The server takes such a pairing only over its socket, which only that user can open.
pub fn pair_here(
    address: &Address,
    name: &str,
    access: ClientAccess,
    timeout: Duration,
) -> Result<Pairing, Error> {
    let body = Pair::Here {
        name: name.to_owned(),
        access,
    };

    send(address, &body, timeout)
}

/// Sends one request of pairing, and gives the pairing that its answer holds, with no address.
fn send(address: &Address, body: &Pair, timeout: Duration) -> Result<Pairing, Error> {
    let agent = address.client_agent(timeout);
    let request = Request::Post(Some(json_of(body)));
    let paired: Paired = exchange(&agent, address, None, request, "/v1/pair")?;

    Ok(Pairing {
        server: None,
        token: paired.token,
        id: paired.client.id,
        name: paired.client.name,
        access: paired.client.access,
    })
}
