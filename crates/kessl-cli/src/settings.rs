//! Which vault, which server, and which client token a command uses.

use std::path::{Path, PathBuf};
use std::{env, fs};

use crate::failure::{Failure, WRONG_TOKEN};

const VAULT_FILE: &str = ".kessl";
const DEFAULT_VAULT: &str = "default";
const DEFAULT_SERVER: &str = "http://127.0.0.1:7377";

/// Where the vault name comes from.
pub enum Source {
    Flag,
    Variable,
    File(PathBuf),
    Default,
}

pub struct VaultChoice {
    pub name: String,
    pub source: Source,
}

/// The vault name: `--vault`, then `KESSL_VAULT`, then a file `.kessl` from the current folder
/// upward, then `default`.
pub fn choose_vault(flag: Option<String>) -> Result<VaultChoice, Failure> {
    let (name, source) = match (flag, variable("KESSL_VAULT"), vault_file()) {
        (Some(name), _, _) => (name, Source::Flag),
        (None, Some(name), _) => (name, Source::Variable),
        (None, None, Some(file)) => (first_line(&file)?, Source::File(file)),
        (None, None, None) => (DEFAULT_VAULT.to_owned(), Source::Default),
    };

    let allowed =
        |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_".contains(&byte);
    if !(1..=64).contains(&name.len()) || !name.bytes().all(allowed) {
        return Err(Failure::usage(format!(
            "{name:?} is no vault name: a vault name has lowercase letters, digits, `-`, and `_`, from 1 to 64 characters"
        )));
    }

    Ok(VaultChoice { name, source })
}

/// The address of the server: `--server`, then `KESSL_SERVER`, then the file `server.address`
/// that the server of the vault wrote, then `http://127.0.0.1:7377`.
pub fn server_address(flag: Option<String>, vault: &str) -> String {
    let written = || {
        let file = vault_folder(vault)?.join("server.address");

        fs::read_to_string(file).ok()
    };
    let address = flag
        .or_else(|| variable("KESSL_SERVER"))
        .or_else(written)
        .unwrap_or_else(|| DEFAULT_SERVER.to_owned());

    address.trim().trim_end_matches('/').to_owned()
}

/// The client token: the file of `--token-file`, then `KESSL_TOKEN`, then `client.token` in the
/// folder of the vault.
pub fn client_token(flag: Option<PathBuf>, vault: &str) -> Result<String, Failure> {
    let file = match (flag, variable("KESSL_TOKEN")) {
        (Some(file), _) => file,
        (None, Some(token)) => return Ok(token.trim().to_owned()),
        (None, None) => vault_folder(vault)
            .ok_or_else(|| Failure::new(WRONG_TOKEN, "no_token", "HOME is not set"))?
            .join("client.token"),
    };

    let token = fs::read_to_string(&file).map_err(|error| {
        let reason = format!(
            "cannot read the client token in {}: {error}",
            file.display()
        );

        Failure::new(WRONG_TOKEN, "no_token", reason)
    })?;

    Ok(token.trim().to_owned())
}

/// The default folder of the own files of the server of a vault.
fn vault_folder(vault: &str) -> Option<PathBuf> {
    let config_home = match env::var_os("XDG_CONFIG_HOME").filter(|folder| !folder.is_empty()) {
        Some(folder) => PathBuf::from(folder),
        None => PathBuf::from(env::var_os("HOME")?).join(".config"),
    };

    Some(config_home.join("kessl").join(vault))
}

/// The nearest file `.kessl`, from the current folder upward.
fn vault_file() -> Option<PathBuf> {
    let current = env::current_dir().ok()?;

    current
        .ancestors()
        .map(|folder| folder.join(VAULT_FILE))
        .find(|file| file.is_file())
}

fn first_line(file: &Path) -> Result<String, Failure> {
    let text = fs::read_to_string(file)
        .map_err(|error| Failure::usage(format!("cannot read {}: {error}", file.display())))?;

    Ok(text.lines().next().unwrap_or_default().trim().to_owned())
}

/// A variable of the environment that is set and not empty.
fn variable(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.is_empty())
}
