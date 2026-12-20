use std::convert::Infallible;
use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use std::{env, fs};

use clap::Parser;
use kessl_bridge::Server;

/// A locked server asks its owner for the PIN before it answers, so the bridge waits as long as
/// a person needs to type one. The keepalive packets keep the browser waiting in that time.
const SERVER_TIMEOUT: Duration = Duration::from_secs(120);

const DEFAULT_SERVER: &str = "http://127.0.0.1:7377";

/// The bridge of kessl: a virtual security key that passes each request to a server
#[derive(Parser)]
#[command(name = "kessl-bridge", version, about)]
struct Flags {
    /// The name of the vault, which picks the default token file and the name of the device
    #[arg(long, default_value = "default", value_parser = vault_name)]
    vault: String,

    /// The address of the server [default: the file server.address of the vault, then http://127.0.0.1:7377]
    #[arg(long)]
    server: Option<String>,

    /// The file that holds the bridge token [default: $XDG_CONFIG_HOME/kessl/<VAULT>/bridge.token]
    #[arg(long)]
    token_file: Option<PathBuf>,
}

fn main() -> ExitCode {
    let flags = Flags::parse();

    let Err(error) = run(flags);
    eprintln!("kessl-bridge: {error}");

    ExitCode::FAILURE
}

fn run(flags: Flags) -> Result<Infallible, Box<dyn Error>> {
    let address = match flags.server {
        Some(address) => address,
        None => server_address(&flags.vault)?,
    };
    eprintln!("kessl-bridge: the server is {address}");

    let token_file = match flags.token_file {
        Some(file) => file,
        None => default_token_file(&flags.vault)?,
    };
    let bridge_token = fs::read_to_string(&token_file).map_err(|error| {
        format!(
            "cannot read the bridge token in {}: {error}",
            token_file.display()
        )
    })?;
    let server = Server::new(&address, bridge_token.trim(), SERVER_TIMEOUT);

    let device = kessl_bridge::make_device(&flags.vault)?;

    kessl_bridge::run(device, server).map_err(Into::into)
}

/// The name of a vault has lowercase letters, digits, `-`, and `_`, from 1 to 64 characters.
fn vault_name(text: &str) -> Result<String, &'static str> {
    let allowed =
        |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_".contains(&byte);
    if !(1..=64).contains(&text.len()) || !text.bytes().all(allowed) {
        return Err(
            "a vault name has lowercase letters, digits, `-`, and `_`, from 1 to 64 characters",
        );
    }

    Ok(text.to_owned())
}

/// `bridge.token` in the default folder of the own files of the server of a vault.
fn default_token_file(vault: &str) -> Result<PathBuf, Box<dyn Error>> {
    Ok(vault_folder(vault)?.join("bridge.token"))
}

/// The address that the server of a vault wrote to `server.address` when it listened, or the
/// default address when the folder holds no such file.
fn server_address(vault: &str) -> Result<String, Box<dyn Error>> {
    match fs::read_to_string(vault_folder(vault)?.join("server.address")) {
        Ok(address) => Ok(address.trim().to_owned()),
        Err(_) => Ok(DEFAULT_SERVER.to_owned()),
    }
}

/// The default folder of the own files of the server of a vault.
fn vault_folder(vault: &str) -> Result<PathBuf, Box<dyn Error>> {
    let config_home = match env::var_os("XDG_CONFIG_HOME").filter(|folder| !folder.is_empty()) {
        Some(folder) => PathBuf::from(folder),
        None => PathBuf::from(env::var_os("HOME").ok_or("HOME is not set")?).join(".config"),
    };

    Ok(config_home.join("kessl").join(vault))
}
