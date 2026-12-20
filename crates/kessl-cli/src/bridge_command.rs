//! The command `kessl bridge`: the settings of the bridge, the command `pair`, and the device on
//! `/dev/uhid`. The connection to the server is in `kessl_core::client`, and the loop of the bridge
//! is in the crate `kessl-fido`, in `kessl_fido::bridge`.

use std::convert::Infallible;
use std::error::Error;
use std::process::ExitCode;
use std::time::Duration;

use clap::error::ErrorKind;
use clap::{Args, Subcommand};
use kessl_core::client::Client;
use kessl_core::settings::{Environment, Machine, Program, Setting};
use kessl_fido::bridge::{self, Server};

/// A locked server asks its user for the PIN before it answers, so the bridge waits as long as
/// a person needs to type one. The keepalive packets keep the browser waiting in that time.
const SERVER_TIMEOUT: Duration = Duration::from_secs(120);

/// The flags of `kessl bridge`. A flag here takes the place of the global flag of `kessl` with
/// the same name, so `kessl bridge` takes the settings of the bridge and no setting of the CLI.
#[derive(Args)]
#[command(version, after_help = kessl_core::settings::HELP)]
pub struct Flags {
    /// The name of the vault, which picks the socket, the pairing, and the name of the device [default: default]
    #[arg(long, global = true)]
    vault: Option<String>,

    /// The folder of the vault, which holds config.toml [default: $XDG_CONFIG_HOME/kessl/<VAULT>]
    #[arg(long, global = true)]
    dir: Option<String>,

    /// The address of the server as a URL [default: the address that `kessl bridge pair` kept, then the socket of the vault]
    #[arg(long)]
    server: Option<String>,

    /// The file that holds the client token of the bridge [default: the client token of its pairing]
    #[arg(long)]
    bridge_token_file: Option<String>,

    /// The global flag `--json` of the CLI, which the bridge refuses.
    #[arg(long, hide = true)]
    json: bool,

    /// The global flag `--client-token-file` of the CLI, which the bridge refuses.
    #[arg(long, hide = true)]
    client_token_file: Option<String>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Pair the bridge with the server of a pairing URL, and keep its address and the client
    /// token. A bridge on the machine of its server pairs itself over the socket with no URL
    Pair { url: String },
}

/// Runs the bridge, or pairs it. The bridge runs until its device fails.
pub fn main(flags: Flags) -> ExitCode {
    let flags_of_the_client = [
        ("--json", flags.json),
        ("--client-token-file", flags.client_token_file.is_some()),
    ];
    for (flag, is_given) in flags_of_the_client {
        if is_given {
            let reason = format!("the bridge takes no {flag}\n");
            clap::Error::raw(ErrorKind::UnknownArgument, reason).exit();
        }
    }

    let result = match flags.command {
        Some(Commands::Pair { ref url }) => pair(url, &flags),
        None => run(flags).map(|never| match never {}),
    };
    if let Err(error) = result {
        eprintln!("kessl bridge: {error}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

/// Pairs the bridge: sends the pairing code of the URL to its server, and keeps the address of
/// the server and the client token under the vault name.
fn pair(url: &str, flags: &Flags) -> Result<(), Box<dyn Error>> {
    let settings = settings_of(flags)?;
    let file = kessl_core::client::pairing_file(&settings)?;

    let pairing = kessl_core::client::pair(url, SERVER_TIMEOUT)?;
    pairing.write(&file)?;
    eprintln!(
        "kessl bridge: paired as {}, with the access {}",
        pairing.name, pairing.access
    );

    Ok(())
}

fn run(flags: Flags) -> Result<Infallible, Box<dyn Error>> {
    let settings = settings_of(&flags)?;
    let client = Client::new(&settings)?;
    eprintln!("kessl bridge: the server is {}", client.address());

    let connection = client.connect(SERVER_TIMEOUT)?;
    if connection.paired_now() {
        eprintln!("kessl bridge: paired over the socket, with the access sign");
    }
    let server = Server::new(connection.address(), connection.token(), SERVER_TIMEOUT);

    let device = bridge::make_device(&settings.vault().text)?;

    bridge::run(device, server).map_err(Into::into)
}

/// The settings of the bridge on this machine.
fn settings_of(flags: &Flags) -> Result<Machine, kessl_core::settings::Error> {
    let flags = [
        (Setting::Vault, flags.vault.clone()),
        (Setting::Dir, flags.dir.clone()),
        (Setting::Server, flags.server.clone()),
        (Setting::BridgeTokenFile, flags.bridge_token_file.clone()),
    ];

    Machine::load(Program::Bridge, flags, Environment::of_process()?)
}
