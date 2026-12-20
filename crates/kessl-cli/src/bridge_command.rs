//! The command `kessl bridge`: the settings of the bridge, the command `pair`, the pairing, the
//! address of the server, and the device on `/dev/uhid`. The loop of the bridge is in the
//! crate `kessl-fido`, in `kessl_fido::bridge`.

use std::convert::Infallible;
use std::error::Error;
use std::fs;
use std::process::ExitCode;
use std::time::Duration;

use clap::error::ErrorKind;
use clap::{Args, Subcommand};
use kessl_core::client::{Address, Pairing};
use kessl_core::settings::{Environment, Machine, Program, Setting};
use kessl_fido::bridge::{self, Server};

/// A locked server asks its user for the PIN before it answers, so the bridge waits as long as
/// a person needs to type one. The keepalive packets keep the browser waiting in that time.
const SERVER_TIMEOUT: Duration = Duration::from_secs(120);

/// The name of the bridge among the pairings that the clients of its user keep, and its name as
/// a client of a server that it pairs with over the socket. The pairings that bridges keep have
/// this name, so it stays the same when the name of the command changes. See ADR-0021.
const PROGRAM: &str = "kessl-bridge";

/// The flags of `kessl bridge`. A flag here takes the place of the global flag of `kessl` with
/// the same name, so `kessl bridge` takes the settings of the bridge and no setting of the client.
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

    /// The global flag `--json` of the client, which the bridge refuses.
    #[arg(long, hide = true)]
    json: bool,

    /// The global flag `--client-token-file` of the client, which the bridge refuses.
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
    let file = kessl_core::client::pairing_file(PROGRAM, &settings.vault().text)?;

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
    let vault = &settings.vault().text;
    let kept = Pairing::kept(PROGRAM, vault)?;

    let address = Address::of(&settings, kept.as_ref())?;
    eprintln!("kessl bridge: the server is {address}");

    // The setting has no default, so it has a value only when a flag, a variable, or the config
    // file gives one.
    // The client token of a pairing goes only to the server of that pairing.
    let paired_here = kept.filter(|(pairing, _)| match (&pairing.server, &address) {
        (Some(server), Address::Url(url)) => server == url,
        (None, Address::Socket(_)) => true,
        _ => false,
    });
    let client_token = match (settings.get(Setting::BridgeTokenFile), paired_here) {
        (Ok(file), _) => fs::read_to_string(&file.text)
            .map_err(|error| {
                format!(
                    "cannot read the client token of the bridge in {}: {error}",
                    file.text
                )
            })?
            .trim()
            .to_owned(),
        (Err(_), Some((pairing, _))) => pairing.token,
        (Err(_), None) => pair_here(&address, vault)?,
    };
    let server = Server::new(&address, &client_token, SERVER_TIMEOUT);

    let device = bridge::make_device(vault)?;

    bridge::run(device, server).map_err(Into::into)
}

/// Pairs the bridge with the server of its own user, over the socket of the vault, with the
/// access `sign` and no pairing code, and keeps the pairing. A bridge that reaches its server
/// over the network pairs with a pairing URL.
fn pair_here(address: &Address, vault: &str) -> Result<String, Box<dyn Error>> {
    let Address::Socket(_) = address else {
        let reason = format!(
            "the bridge is not paired with the server at {address}: `kessl bridge pair <url>` pairs it"
        );
        return Err(reason.into());
    };
    let file = kessl_core::client::pairing_file(PROGRAM, vault)?;

    let pairing = kessl_core::client::pair_here(address, PROGRAM, "sign", SERVER_TIMEOUT)?;
    pairing.write(&file)?;
    eprintln!("kessl bridge: paired over the socket, with the access sign");

    Ok(pairing.token)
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
