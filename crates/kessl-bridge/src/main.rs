use std::convert::Infallible;
use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use std::{env, fs};

use clap::Parser;
use kessl_bridge::Server;

/// Chromium drops a security key that is silent for 20 seconds, so the bridge gives up before that.
const SERVER_TIMEOUT: Duration = Duration::from_secs(10);

/// The bridge of kessl: a virtual security key that passes each request to a server
#[derive(Parser)]
#[command(name = "kessl-bridge", version, about)]
struct Flags {
    /// The address of the server
    #[arg(long, default_value = "http://127.0.0.1:7377")]
    server: String,

    /// The file that holds the client token [default: $XDG_CONFIG_HOME/kessl/client.token]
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
    let token_file = match flags.token_file {
        Some(file) => file,
        None => default_token_file()?,
    };
    let client_token = fs::read_to_string(&token_file).map_err(|error| {
        format!(
            "cannot read the client token in {}: {error}",
            token_file.display()
        )
    })?;
    let server = Server::new(&flags.server, client_token.trim(), SERVER_TIMEOUT);

    let device = kessl_bridge::make_device()?;

    kessl_bridge::run(device, server).map_err(Into::into)
}

/// `client.token` in the default folder of the server's own files.
fn default_token_file() -> Result<PathBuf, Box<dyn Error>> {
    let config_home = match env::var_os("XDG_CONFIG_HOME").filter(|folder| !folder.is_empty()) {
        Some(folder) => PathBuf::from(folder),
        None => PathBuf::from(env::var_os("HOME").ok_or("HOME is not set")?).join(".config"),
    };

    Ok(config_home.join("kessl").join("client.token"))
}
