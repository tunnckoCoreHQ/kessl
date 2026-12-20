use std::convert::Infallible;
use std::error::Error;
use std::fs;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use kessl_bridge::Server;
use kessl_client::Address;
use kessl_settings::{Environment, Machine, Program, Setting};

/// A locked server asks its owner for the PIN before it answers, so the bridge waits as long as
/// a person needs to type one. The keepalive packets keep the browser waiting in that time.
const SERVER_TIMEOUT: Duration = Duration::from_secs(120);

/// The bridge of kessl: a virtual security key that passes each request to a server
#[derive(Parser)]
#[command(name = "kessl-bridge", version, about, after_help = kessl_settings::HELP)]
struct Flags {
    /// The name of the vault, which picks the default folder, the socket of the server, and the name of the device [default: default]
    #[arg(long)]
    vault: Option<String>,

    /// The folder of the vault: config.toml and the bridge token file [default: $XDG_CONFIG_HOME/kessl/<VAULT>]
    #[arg(long)]
    dir: Option<String>,

    /// The TCP address of the server, as a URL. TCP has no TLS yet [default: the socket $XDG_RUNTIME_DIR/kessl/<VAULT>.sock]
    #[arg(long)]
    server: Option<String>,

    /// The file that holds the bridge token [default: bridge.token in the folder of the vault]
    #[arg(long)]
    bridge_token_file: Option<String>,
}

fn main() -> ExitCode {
    let flags = Flags::parse();

    let Err(error) = run(flags);
    eprintln!("kessl-bridge: {error}");

    ExitCode::FAILURE
}

fn run(flags: Flags) -> Result<Infallible, Box<dyn Error>> {
    let flags = [
        (Setting::Vault, flags.vault),
        (Setting::Dir, flags.dir),
        (Setting::Server, flags.server),
        (Setting::BridgeTokenFile, flags.bridge_token_file),
    ];
    let settings = Machine::load(Program::Bridge, flags, Environment::of_process()?)?;

    let address = Address::of(&settings)?;
    eprintln!("kessl-bridge: the server is {address}");

    let token_file = settings.get(Setting::BridgeTokenFile)?.text;
    let bridge_token = fs::read_to_string(&token_file)
        .map_err(|error| format!("cannot read the bridge token in {token_file}: {error}"))?;
    let server = Server::new(&address, bridge_token.trim(), SERVER_TIMEOUT);

    let device = kessl_bridge::make_device(&settings.vault().text)?;

    kessl_bridge::run(device, server).map_err(Into::into)
}
