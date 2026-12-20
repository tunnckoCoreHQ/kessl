//! The pairing of a client with a server: the pairing URL, the request that sends its pairing
//! code, and the file where the client keeps what pairing gave it.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::client::connection::{Request, exchange};
use crate::client::{Address, Error};
use crate::settings::{Machine, Setting, Source, Value};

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
    /// `full` or `sign`.
    pub access: String,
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

/// The pairing URL of a pairing code: the address of the server, then `/#` and the code. A
/// browser sends no fragment of a URL, so a pairing URL that someone opens there gives the code
/// to nobody.
pub fn pairing_url(address: &str, code: &str) -> String {
    format!("{}/#{code}", address.trim_end_matches('/'))
}

/// Sends the pairing code of a pairing URL to its server, and gives the pairing that the client
/// keeps. A request that takes longer than `timeout` counts as no answer.
pub fn pair(url: &str, timeout: Duration) -> Result<Pairing, Error> {
    let (address, code) = address_and_code(url)?;
    let address = Address::Url(address.to_owned());

    let paired = send(&address, json!({"code": code}), timeout)?;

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
    access: &str,
    timeout: Duration,
) -> Result<Pairing, Error> {
    send(address, json!({"name": name, "access": access}), timeout)
}

/// Sends one request of pairing, and gives the pairing that its answer holds, with no address.
fn send(address: &Address, body: serde_json::Value, timeout: Duration) -> Result<Pairing, Error> {
    let agent = address.client_agent(timeout);
    let answer = exchange(
        &agent,
        address,
        None,
        Request::Post(Some(&body)),
        "/v1/pair",
    )?;

    let field = |name: &str| {
        let no_pairing = || Error::Answer {
            address: address.to_string(),
        };

        answer[name]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(no_pairing)
    };

    Ok(Pairing {
        server: None,
        token: field("token")?,
        id: field("id")?,
        name: field("name")?,
        access: field("access")?,
    })
}

/// The address of the server and the pairing code of a pairing URL.
fn address_and_code(url: &str) -> Result<(&str, &str), Error> {
    let (address, code) = url.trim().split_once('#').ok_or(Error::Url)?;
    let address = address.trim_end_matches('/');

    let is_http = address.starts_with("http://") || address.starts_with("https://");
    if !is_http || code.is_empty() {
        return Err(Error::Url);
    }

    Ok((address, code))
}
