//! The CLI of kessl. It asks a running server over the HTTP API with the client token, or with
//! the service key of an agent. It opens no entry.
//!
//! A secret comes in on the standard input, a value goes out on the standard output alone, and an
//! error goes to the standard error with its own exit code. Only `unlock` and `service-key add`
//! may prompt: for the PIN, when it has no other source.
//!
//! Two commands run other programs than this client, each behind a cargo feature of its own: the
//! command `kessl bridge` runs the bridge, a client of its own, in `bridge_command`, and the
//! command `kessl server` runs the server of a vault on this machine, in `server_command`.

#[cfg(all(feature = "bridge", target_os = "linux"))]
mod bridge_command;
mod failure;
#[cfg(feature = "server")]
mod server_command;

use std::env;
use std::io::{self, IsTerminal};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine, prelude::BASE64_STANDARD};
use clap::error::ErrorKind;
use clap::{Args, Parser, Subcommand, ValueEnum};
use kessl_core::api::{
    self, ClientAccess, Derivation, DerivedKey, ErrorCode, Generated, ListedEntry, MadeServiceKey,
    NewClient, NewEntry, NewServiceKey, NextCode, PairingCode, Replacement, ShownEntry,
    ShownSecret, Status, Unlock,
};
use kessl_core::client::{Address, Client, Connection, Pairing};
use kessl_core::settings::{Environment, Machine, Program, Setting, Source};
use kessl_core::vault::{Algorithm, CharacterSet, Recipe, Secret, ServiceKey};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use qrcode::render::unicode::Dense1x2;
use serde_json::{Value, json};

use crate::failure::{FAILED, Failure, MORE_THAN_ONE, NOT_FOUND, USAGE};

const PIN_VARIABLE: &str = "KESSL_PIN";

/// A locked server asks its user for the PIN before it answers, so the client waits as long as
/// the bridge does.
const TIMEOUT: Duration = Duration::from_secs(120);

/// The CLI of kessl: it asks a running server, and every command works in a pipe
#[derive(Parser)]
#[command(name = "kessl", version, about, after_help = kessl_core::settings::HELP)]
struct Cli {
    /// Answer with JSON, and report an error as JSON
    #[arg(long, global = true)]
    json: bool,

    /// The name of the vault [default: a file .kessl from here upward, then default]
    #[arg(long, global = true)]
    vault: Option<String>,

    /// The folder of the vault, which holds config.toml [default: $XDG_CONFIG_HOME/kessl/<VAULT>]
    #[arg(long, global = true)]
    dir: Option<String>,

    /// The TCP address of the server, as a URL. TCP has no TLS yet [default: the address that `kessl pair` kept, then the socket $XDG_RUNTIME_DIR/kessl/<VAULT>.sock]
    #[arg(long, global = true)]
    server: Option<String>,

    /// The file that holds the client token, for when $KESSL_TOKEN holds none [default: the client token of the pairing]. A service key in $KESSL_SERVICE_KEY wins over it
    #[arg(long, global = true)]
    client_token_file: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Print `locked` or `unlocked`, and the time until a server with an idle lock locks itself
    Status,
    /// Lock the server
    Lock,
    /// Unlock the server, with the PIN from $KESSL_PIN, else from a piped standard input, else
    /// from a prompt without echo
    Unlock,
    /// List the entries, of one site or of every site
    Ls { site: Option<String> },
    /// Print the secret value of an entry
    Show { entry: String },
    /// Add an entry with the secret from the standard input, and print its id
    Add {
        entry: String,
        #[command(flatten)]
        fields: Fields,
    },
    /// Replace the secret of an entry with the secret from the standard input
    Set {
        entry: String,
        #[command(flatten)]
        fields: Fields,
    },
    /// Remove an entry
    Rm { entry: String },
    /// Print the next code of a `totp` or `hotp` entry
    Code { entry: String },
    /// Print a derived key of a `seed` entry as hex
    Derive {
        entry: String,
        context: String,
        /// The bytes of the derived key
        #[arg(long, default_value_t = 32)]
        length: usize,
    },
    /// Print a new random secret from a recipe
    Gen(RecipeFlags),
    /// Manage the service keys, which let an agent use the vault while the server is locked
    ServiceKey {
        #[command(subcommand)]
        command: ServiceKeyCommands,
    },
    /// Print which vault the client uses and why
    Vault,
    /// Print every setting of each of the three programs, with its value and the place it came from
    Settings,
    /// Pair this client with the server of a pairing URL, and keep its address and the client
    /// token. A client on the machine of its server pairs itself over the socket with no URL
    Pair { url: String },
    /// List the clients of the server, or add or remove one
    Clients {
        #[command(subcommand)]
        command: Option<ClientsCommand>,
    },
    /// Run the bridge: the client that the computer sees as a security key
    #[cfg(all(feature = "bridge", target_os = "linux"))]
    Bridge(bridge_command::Flags),
    /// Run the server of a vault on this machine, and make, recover, and rotate its server key
    #[cfg(feature = "server")]
    Server(server_command::Command),
}

#[derive(Subcommand)]
enum ClientsCommand {
    /// Print a pairing URL for a new client, which works once, for ten minutes
    Add {
        /// The name of the new client
        name: String,

        /// What the client may ask: `full` is every request, and `sign` is only the requests of a
        /// security key
        #[arg(long, value_enum)]
        access: ClientAccessFlag,

        /// The address of the server as the new client reaches it [default: the TCP address that
        /// this client uses]
        #[arg(long)]
        address: Option<String>,
    },
    /// Remove a client by its id or its name, so its client token stops working at once
    Rm { client: String },
}

#[derive(Subcommand)]
enum ServiceKeyCommands {
    /// Make a service key, which the user confirms with the PIN, and print it once: the agent has it in $KESSL_SERVICE_KEY
    Add {
        name: String,
        /// What the key gives: `read`, or `write`, which includes `read`
        #[arg(long, value_enum, default_value = "read")]
        access: Access,
    },
    /// List the service keys
    Ls,
    /// Remove a service key, by its name or its id
    Rm { name: String },
}

#[derive(Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
enum ClientAccessFlag {
    Full,
    Sign,
}

impl From<ClientAccessFlag> for ClientAccess {
    fn from(access: ClientAccessFlag) -> Self {
        match access {
            ClientAccessFlag::Full => Self::Full,
            ClientAccessFlag::Sign => Self::Sign,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
enum Access {
    Read,
    Write,
}

impl From<Access> for kessl_core::vault::Access {
    fn from(access: Access) -> Self {
        match access {
            Access::Read => Self::Read,
            Access::Write => Self::Write,
        }
    }
}

/// The kind of the secret on the standard input, and the fields that the kind needs.
#[derive(Args)]
struct Fields {
    /// The kind of the secret [default: password]
    #[arg(long, value_enum)]
    kind: Option<Kind>,

    /// The username of a `password`
    #[arg(long)]
    username: Option<String>,

    /// The digits of a `totp` or `hotp` code [default: 6]
    #[arg(long)]
    digits: Option<u8>,

    /// The seconds that one `totp` code lasts [default: 30]
    #[arg(long)]
    period: Option<u64>,

    /// The counter of the next `hotp` code [default: 0]
    #[arg(long)]
    counter: Option<u64>,

    /// The hash of a `totp` or `hotp` code [default: sha1]
    #[arg(long, value_enum)]
    algorithm: Option<AlgorithmFlag>,
}

#[derive(Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
enum AlgorithmFlag {
    Sha1,
    Sha256,
    Sha512,
}

impl From<AlgorithmFlag> for Algorithm {
    fn from(algorithm: AlgorithmFlag) -> Self {
        match algorithm {
            AlgorithmFlag::Sha1 => Self::Sha1,
            AlgorithmFlag::Sha256 => Self::Sha256,
            AlgorithmFlag::Sha512 => Self::Sha512,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
enum Kind {
    Note,
    ApiKey,
    Password,
    Totp,
    Hotp,
    Passkey,
    Seed,
}

#[derive(Args)]
struct RecipeFlags {
    /// What the generator makes
    #[arg(long, value_enum, default_value = "characters")]
    recipe: RecipeName,

    /// The characters of `characters` [default: 20] or of `pronounceable` [default: 12]
    #[arg(long)]
    length: Option<usize>,

    /// The sets of `characters`, with commas between [default: every set]
    #[arg(long, value_delimiter = ',', value_enum)]
    sets: Vec<SetFlag>,

    /// The pattern of `mask`, such as `?u?l?l-?d?d`
    #[arg(long)]
    mask: Option<String>,

    /// The words of `phrase` [default: 6] or of `bip39` [default: 12]
    #[arg(long)]
    words: Option<usize>,

    /// The text between the words of `phrase` [default: -]
    #[arg(long)]
    separator: Option<String>,
}

#[derive(Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
enum SetFlag {
    Lowercase,
    Uppercase,
    Digits,
    Symbols,
}

impl From<SetFlag> for CharacterSet {
    fn from(set: SetFlag) -> Self {
        match set {
            SetFlag::Lowercase => Self::Lowercase,
            SetFlag::Uppercase => Self::Uppercase,
            SetFlag::Digits => Self::Digits,
            SetFlag::Symbols => Self::Symbols,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
#[value(rename_all = "snake_case")]
enum RecipeName {
    Characters,
    Pronounceable,
    Mask,
    Phrase,
    Bip39,
    Uuid,
}

/// The answer of a command: the text for the standard output, and the same as JSON.
struct Answer {
    text: String,
    json: Value,
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => return refuse_arguments(error),
    };

    #[cfg(all(feature = "bridge", target_os = "linux"))]
    if let Commands::Bridge(flags) = cli.command {
        return bridge_command::main(flags);
    }
    #[cfg(feature = "server")]
    if let Commands::Server(command) = cli.command {
        return server_command::main(command);
    }

    let as_json = cli.json;

    match run(cli) {
        Ok(answer) if as_json => println!("{}", answer.json),
        Ok(answer) if answer.text.is_empty() => {}
        Ok(answer) => println!("{}", answer.text),
        Err(failure) => {
            report(&failure, as_json);
            return ExitCode::from(failure.exit);
        }
    }

    ExitCode::SUCCESS
}

/// Prints the help or the version, or reports arguments that clap refuses as a usage failure.
fn refuse_arguments(error: clap::Error) -> ExitCode {
    if matches!(
        error.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    ) {
        error.exit();
    }

    let as_json = std::env::args().any(|argument| argument == "--json");
    if !as_json {
        error.exit();
    }
    report(&Failure::usage(error.to_string()), as_json);

    ExitCode::from(USAGE)
}

fn report(failure: &Failure, as_json: bool) {
    if as_json {
        eprintln!("{}", failure.to_json());
    } else {
        eprintln!("kessl: {}", failure.message);
    }
}

fn run(cli: Cli) -> Result<Answer, Failure> {
    let flags = [
        (Setting::Vault, cli.vault),
        (Setting::Dir, cli.dir),
        (Setting::Server, cli.server),
        (Setting::ClientTokenFile, cli.client_token_file),
    ];
    let environment = Environment::of_process()?;
    if let Commands::Settings = cli.command {
        return every_setting(&flags, &environment);
    }

    let settings = Machine::load(Program::Client, flags, environment)?;
    let command = match cli.command {
        Commands::Vault => return Ok(which_vault(settings.vault())),
        Commands::Pair { url } => return pair(&url, &settings),
        command => command,
    };

    let server = Client::new(&settings)?.connect(TIMEOUT)?;

    match command {
        Commands::Status => status(&server),
        Commands::Lock => lock(&server),
        Commands::Unlock => unlock(&server),
        Commands::Ls { site } => list(&server, site),
        Commands::Show { entry } => show(&server, &entry, cli.json),
        Commands::Add { entry, fields } => add(&server, &entry, fields, cli.json),
        Commands::Set { entry, fields } => set(&server, &entry, fields, cli.json),
        Commands::Rm { entry } => remove(&server, &entry),
        Commands::Code { entry } => code(&server, &entry),
        Commands::Derive {
            entry,
            context,
            length,
        } => derive(&server, &entry, &context, length),
        Commands::Gen(flags) => generate(&server, flags),
        Commands::ServiceKey { command } => match command {
            ServiceKeyCommands::Add { name, access } => add_service_key(&server, &name, access),
            ServiceKeyCommands::Ls => list_service_keys(&server),
            ServiceKeyCommands::Rm { name } => remove_service_key(&server, &name),
        },
        Commands::Clients { command: None } => list_clients(&server),
        Commands::Clients {
            command:
                Some(ClientsCommand::Add {
                    name,
                    access,
                    address,
                }),
        } => add_client(&server, &name, access.into(), address),
        Commands::Clients {
            command: Some(ClientsCommand::Rm { client }),
        } => remove_client(&server, &client),
        Commands::Vault | Commands::Settings | Commands::Pair { .. } => {
            unreachable!("the command asks no server with a client token")
        }
        #[cfg(all(feature = "bridge", target_os = "linux"))]
        Commands::Bridge(_) => unreachable!("`main` runs the bridge"),
        #[cfg(feature = "server")]
        Commands::Server(_) => unreachable!("`main` runs the server"),
    }
}

fn which_vault(vault: &kessl_core::settings::Value) -> Answer {
    let (source, file) = source_as_json(&vault.source);

    Answer {
        text: format!("{}\t{}", vault.text, vault.place()),
        json: json!({"vault": vault.text, "source": source, "file": file}),
    }
}

/// Every setting of each of the three programs, as a program that starts here with these flags
/// takes it: one line for each, with the program, the name, the value, and the place that gave
/// the value. The server and the bridge are apart from the client, because each program finds
/// its own vault name and its own folder.
fn every_setting(
    flags: &[(Setting, Option<String>)],
    environment: &Environment,
) -> Result<Answer, Failure> {
    let mut lines = Vec::new();
    let mut json = Vec::new();

    for program in Program::ALL {
        let settings = Machine::load(program, flags.to_vec(), environment.clone())?;
        let kept = match program {
            Program::Server => None,
            Program::Bridge | Program::Client => Pairing::kept(&settings)?,
        };

        for (setting, value) in settings.every() {
            let value = match setting {
                Setting::Server => {
                    value.map(|server| Pairing::server_setting(kept.as_ref(), server))
                }
                _ => value,
            };
            let (text, place, source, file, reason) = match &value {
                Ok(value) => {
                    let (source, file) = source_as_json(&value.source);

                    (Some(value.text.as_str()), value.place(), source, file, None)
                }
                Err(reason) => {
                    let reason = reason.to_string();

                    (
                        None,
                        format!("no value: {reason}"),
                        "none",
                        None,
                        Some(reason),
                    )
                }
            };

            lines.push(format!(
                "{}\t{}\t{}\t{place}",
                program.name(),
                setting.name(),
                text.unwrap_or_default()
            ));
            json.push(json!({
                "program": program.name(),
                "name": setting.name(),
                "value": text,
                "source": source,
                "file": file,
                "reason": reason,
                "variable": setting.variable(),
            }));
        }
    }

    Ok(Answer {
        text: lines.join("\n"),
        json: Value::Array(json),
    })
}

/// The place of a value for `--json`: one word, and the file when a file gave the value.
fn source_as_json(source: &Source) -> (&'static str, Option<&std::path::Path>) {
    match source {
        Source::Flag => ("flag", None),
        Source::Variable => ("variable", None),
        Source::File(file) => ("file", Some(file)),
        Source::Pairing(file) => ("pairing", Some(file)),
        Source::Default => ("default", None),
    }
}

/// Pairs this client: sends the pairing code of the URL to its server, and keeps the address of
/// the server and the client token under the vault name.
fn pair(url: &str, settings: &Machine) -> Result<Answer, Failure> {
    let file = kessl_core::client::pairing_file(settings)?;

    let pairing = kessl_core::client::pair(url, TIMEOUT)?;
    pairing.write(&file)?;

    Ok(Answer {
        text: String::new(),
        json: json!({
            "id": pairing.id,
            "name": pairing.name,
            "access": pairing.access,
            "server": pairing.server,
            "file": file,
        }),
    })
}

fn list_clients(server: &Connection) -> Result<Answer, Failure> {
    let clients: Vec<api::Client> = server.get("/v1/clients")?;

    let lines: Vec<String> = clients
        .iter()
        .map(|client| {
            let state = match client.paired {
                Some(_) => "paired",
                None => "waiting",
            };

            format!("{}\t{}\t{}\t{state}", client.id, client.name, client.access)
        })
        .collect();

    Ok(Answer {
        text: lines.join("\n"),
        json: json!(clients),
    })
}

/// Asks for a pairing code for a new client, and gives it as a pairing URL. A standard error
/// that is a terminal also gets the URL as a QR code, for a phone.
fn add_client(
    server: &Connection,
    name: &str,
    access: ClientAccess,
    address: Option<String>,
) -> Result<Answer, Failure> {
    // A client on the machine of the server pairs itself over the socket, so a pairing URL is
    // for a client that reaches a TCP address.
    let address = match (address, server.address()) {
        (Some(address), _) => address,
        (None, Address::Url(url)) => url.clone(),
        (None, Address::Socket(_)) => {
            let reason = "this client reaches the server over its socket, and a client on this \
                machine pairs itself there: give `--address` with an address that the new \
                client reaches";
            return Err(Failure::usage(reason));
        }
    };
    let body = NewClient {
        name: name.to_owned(),
        access,
    };
    let made: PairingCode = server.post("/v1/clients", &body)?;

    let url = api::pairing_url(&address, &made.code);
    let mut client = json!(made);
    client["url"] = json!(url);

    if io::stderr().is_terminal() {
        let qr_code = qrcode::QrCode::new(&url)
            .map_err(|error| Failure::new(FAILED, "failed", error.to_string()))?;
        eprintln!("{}", qr_code.render::<Dense1x2>().build());
    }

    Ok(Answer {
        text: url,
        json: client,
    })
}

fn remove_client(server: &Connection, name: &str) -> Result<Answer, Failure> {
    let found = find_client(server, name)?;
    server.delete(&format!("/v1/clients/{}", encoded(&found.id)))?;

    Ok(Answer {
        text: String::new(),
        json: json!(found),
    })
}

/// The client with this id, or the one client with this name.
fn find_client(server: &Connection, text: &str) -> Result<api::Client, Failure> {
    let clients: Vec<api::Client> = server.get("/v1/clients")?;

    if let Some(client) = clients.iter().find(|client| client.id == text) {
        return Ok(client.clone());
    }

    let named: Vec<&api::Client> = clients
        .iter()
        .filter(|client| client.name == text)
        .collect();
    match named.as_slice() {
        [] => {
            let reason = format!("the server has no client {text}");
            Err(Failure::new(NOT_FOUND, "not_found", reason))
        }
        [client] => Ok((*client).clone()),
        several => {
            let ids: Vec<String> = several.iter().map(|client| client.id.clone()).collect();
            let reason = format!(
                "{} clients have the name {text}. Pick one by its id: {}",
                ids.len(),
                ids.join(", ")
            );

            Err(Failure {
                ids,
                ..Failure::new(MORE_THAN_ONE, "more_than_one", reason)
            })
        }
    }
}

fn status(server: &Connection) -> Result<Answer, Failure> {
    let status: Status = server.get("/v1/status")?;
    let text = match (status.locked, status.locks_at) {
        (true, _) => "locked".to_owned(),
        (false, Some(locks_at)) => format!("unlocked\tlocks in {}", time_until(locks_at)),
        (false, None) => "unlocked".to_owned(),
    };

    Ok(Answer {
        text,
        json: json!(status),
    })
}

/// The time from now until a time in seconds since the Unix epoch, such as `9m 58s`.
fn time_until(time: u64) -> humantime::FormattedDuration {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());

    humantime::format_duration(Duration::from_secs(time.saturating_sub(now)))
}

fn lock(server: &Connection) -> Result<Answer, Failure> {
    server.post_empty::<()>("/v1/lock")?;

    Ok(Answer {
        text: String::new(),
        json: json!({"locked": true}),
    })
}

/// Unlocks the server. It reads or asks for a PIN only when the variable holds none and the
/// server says that the vault needs one.
fn unlock(server: &Connection) -> Result<Answer, Failure> {
    let from_variable = env::var(PIN_VARIABLE).ok().filter(|pin| !pin.is_empty());

    match send_unlock(server, from_variable.clone()) {
        Err(failure)
            if failure.code == ErrorCode::PinNeeded.as_str() && from_variable.is_none() =>
        {
            send_unlock(server, Some(pin_from_input()?))?;
        }
        answer => answer?,
    }

    Ok(Answer {
        text: String::new(),
        json: json!({"locked": false}),
    })
}

/// Sends `POST /v1/unlock`: with the PIN, or with no body for a vault with no PIN.
fn send_unlock(server: &Connection, pin: Option<String>) -> Result<(), Failure> {
    match pin {
        Some(pin) => server.post("/v1/unlock", &Unlock { pin: Some(pin) })?,
        None => server.post_empty("/v1/unlock")?,
    }

    Ok(())
}

/// The PIN from a standard input that is piped, else from a prompt without echo.
fn pin_from_input() -> Result<String, Failure> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return rpassword::prompt_password("PIN: ")
            .map_err(|error| Failure::usage(format!("cannot read the PIN: {error}")));
    }

    let input = io::read_to_string(stdin)
        .map_err(|error| Failure::usage(format!("cannot read the standard input: {error}")))?;
    let pin = input.strip_suffix('\n').unwrap_or(&input);
    if pin.is_empty() {
        return Err(Failure::usage("the standard input holds no PIN"));
    }

    Ok(pin.to_owned())
}

fn list(server: &Connection, site: Option<String>) -> Result<Answer, Failure> {
    let path = match site {
        Some(site) => format!("/v1/entries?site={}", encoded(&site)),
        None => "/v1/entries".to_owned(),
    };
    let entries: Vec<ListedEntry> = server.get(&path)?;

    let lines: Vec<String> = entries
        .iter()
        .map(|entry| {
            format!(
                "{}/{}\t{}\t{}",
                entry.site, entry.name, entry.kind, entry.id
            )
        })
        .collect();

    Ok(Answer {
        text: lines.join("\n"),
        json: json!(entries),
    })
}

fn show(server: &Connection, name: &str, as_json: bool) -> Result<Answer, Failure> {
    let found = find_entry(server, name)?;
    let entry: ShownEntry = server.get(&entry_path(&found))?;

    // Without `--json`, a kind with no value that a client can read is a failure: a passkey.
    let text = match (value_of(&entry.secret), as_json) {
        (Some(value), _) => value,
        (None, true) => String::new(),
        (None, false) => {
            let reason = "the server gives no secret value of this kind: `--json` shows the entry";
            return Err(Failure::new(FAILED, "no_value", reason));
        }
    };

    Ok(Answer {
        text,
        json: json!(entry),
    })
}

/// The one field of a secret that `show` prints, and that `add` and `set` read: the text, the
/// key, the password, or the bytes in base64. A passkey that the server shows has none.
fn value_of(secret: &ShownSecret) -> Option<String> {
    let ShownSecret::Secret(secret) = secret else {
        return None;
    };

    let value = match secret {
        Secret::Note { text } => text.clone(),
        Secret::ApiKey { key } | Secret::Totp { key, .. } | Secret::Hotp { key, .. } => key.clone(),
        Secret::Password { password, .. } => password.clone(),
        Secret::Passkey { credential } => BASE64_STANDARD.encode(credential),
        Secret::Seed { seed } => BASE64_STANDARD.encode(seed),
    };

    Some(value)
}

fn add(server: &Connection, name: &str, fields: Fields, as_json: bool) -> Result<Answer, Failure> {
    let (site, name) = site_and_name(name)?;
    let secret = secret_from_input(fields, as_json)?;

    let body = NewEntry {
        site: site.to_owned(),
        name: name.to_owned(),
        secret,
    };
    let entry: ListedEntry = server.post("/v1/entries", &body)?;

    Ok(Answer {
        text: entry.id.clone(),
        json: json!(entry),
    })
}

fn set(server: &Connection, name: &str, fields: Fields, as_json: bool) -> Result<Answer, Failure> {
    let found = find_entry(server, name)?;
    let secret = secret_from_input(fields, as_json)?;

    let body = Replacement {
        name: found.name.clone(),
        secret,
    };
    let entry: ListedEntry = server.put(&entry_path(&found), &body)?;

    Ok(Answer {
        text: String::new(),
        json: json!(entry),
    })
}

fn remove(server: &Connection, name: &str) -> Result<Answer, Failure> {
    let found = find_entry(server, name)?;
    server.delete(&entry_path(&found))?;

    Ok(Answer {
        text: String::new(),
        json: json!(found),
    })
}

fn code(server: &Connection, name: &str) -> Result<Answer, Failure> {
    let found = find_entry(server, name)?;
    let path = format!("{}/code", entry_path(&found));
    let answer: NextCode = server.post_empty(&path)?;

    Ok(Answer {
        text: answer.code.clone(),
        json: json!(answer),
    })
}

fn derive(
    server: &Connection,
    name: &str,
    context: &str,
    length: usize,
) -> Result<Answer, Failure> {
    let found = find_entry(server, name)?;
    let path = format!("{}/derive", entry_path(&found));
    let body = Derivation {
        context: context.to_owned(),
        length,
    };
    let answer: DerivedKey = server.post(&path, &body)?;

    Ok(Answer {
        text: answer.key.clone(),
        json: json!(answer),
    })
}

fn generate(server: &Connection, flags: RecipeFlags) -> Result<Answer, Failure> {
    let recipe = recipe_from_flags(flags)?;
    let answer: Generated = server.post("/v1/generate", &recipe)?;

    Ok(Answer {
        text: answer.value.clone(),
        json: json!(answer),
    })
}

/// Makes a service key. The server shows the key in this one answer and never again.
///
/// The user confirms the key with the PIN. A server with a prompt asks for it there. A server
/// with no prompt answers `pin_needed`, and then the PIN comes from a piped standard input or a
/// prompt without echo, never from `KESSL_PIN`, because the user types it for each key.
fn add_service_key(server: &Connection, name: &str, access: Access) -> Result<Answer, Failure> {
    let mut body = NewServiceKey {
        name: name.to_owned(),
        access: access.into(),
        pin: None,
    };
    let made = server.post::<MadeServiceKey>("/v1/service-keys", &body);
    let made = match made.map_err(Failure::from) {
        Err(failure) if failure.code == ErrorCode::PinNeeded.as_str() => {
            body.pin = Some(pin_from_input()?);
            server.post("/v1/service-keys", &body)?
        }
        made => made?,
    };

    Ok(Answer {
        text: made.key.clone(),
        json: json!(made),
    })
}

fn list_service_keys(server: &Connection) -> Result<Answer, Failure> {
    let keys: Vec<ServiceKey> = server.get("/v1/service-keys")?;

    let lines: Vec<String> = keys
        .iter()
        .map(|key| format!("{}\t{}\t{}", key.name, key.access, key.id))
        .collect();

    Ok(Answer {
        text: lines.join("\n"),
        json: json!(keys),
    })
}

/// Removes the service key with this id, else the one with this name.
fn remove_service_key(server: &Connection, name: &str) -> Result<Answer, Failure> {
    let keys: Vec<ServiceKey> = server.get("/v1/service-keys")?;
    let found = keys
        .iter()
        .find(|key| key.id == name)
        .or_else(|| keys.iter().find(|key| key.name == name));
    let Some(found) = found else {
        let reason = format!("the vault has no service key {name}");
        return Err(Failure::new(NOT_FOUND, "not_found", reason));
    };

    server.delete(&format!("/v1/service-keys/{}", encoded(&found.id)))?;

    Ok(Answer {
        text: String::new(),
        json: json!(found),
    })
}

/// The site and the name of `<site>/<name>`, split at the first `/`.
fn site_and_name(text: &str) -> Result<(&str, &str), Failure> {
    match text.split_once('/') {
        Some((site, name)) if !site.is_empty() && !name.is_empty() => Ok((site, name)),
        _ => Err(Failure::usage(format!(
            "{text:?} names no entry: an entry is named <site>/<name>"
        ))),
    }
}

fn entry_path(entry: &ListedEntry) -> String {
    format!(
        "/v1/entries/{}/{}",
        encoded(&entry.site),
        encoded(&entry.id)
    )
}

/// The entry of `<site>/<name>` or of `<site>/<id>`, without its secret.
fn find_entry(server: &Connection, text: &str) -> Result<ListedEntry, Failure> {
    let (site, name) = site_and_name(text)?;
    let path = format!("/v1/entries?site={}", encoded(site));
    let entries: Vec<ListedEntry> = server.get(&path)?;

    if let Some(entry) = entries.iter().find(|entry| entry.id == name) {
        return Ok(entry.clone());
    }

    let named: Vec<&ListedEntry> = entries.iter().filter(|entry| entry.name == name).collect();
    match named.as_slice() {
        [] => {
            let reason = format!("the vault holds no entry {text}");
            Err(Failure::new(NOT_FOUND, "not_found", reason))
        }
        [entry] => Ok((*entry).clone()),
        several => {
            let ids: Vec<String> = several.iter().map(|entry| entry.id.clone()).collect();
            let reason = format!(
                "{} entries of {site} have the name {name}. Pick one with {site}/<id>: {}",
                ids.len(),
                ids.join(", ")
            );

            Err(Failure {
                ids,
                ..Failure::new(MORE_THAN_ONE, "more_than_one", reason)
            })
        }
    }
}

/// The secret from the standard input as JSON: with `--json` the JSON of the input as it is, for
/// the server to read, or else the secret of the kind of `--kind` with its fields.
fn secret_from_input(fields: Fields, as_json: bool) -> Result<Value, Failure> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        let reason = "the secret comes on the standard input, and this command never prompts";
        return Err(Failure::usage(reason));
    }
    let input = io::read_to_string(stdin)
        .map_err(|error| Failure::usage(format!("cannot read the standard input: {error}")))?;
    let value = input.strip_suffix('\n').unwrap_or(&input);
    if value.is_empty() {
        return Err(Failure::usage("the standard input holds no secret"));
    }

    let given = [
        ("--kind", fields.kind.is_some()),
        ("--username", fields.username.is_some()),
        ("--digits", fields.digits.is_some()),
        ("--period", fields.period.is_some()),
        ("--counter", fields.counter.is_some()),
        ("--algorithm", fields.algorithm.is_some()),
    ];
    if as_json {
        refuse_other_flags("a secret as JSON", &given, &[])?;

        return serde_json::from_str(value)
            .map_err(|error| Failure::usage(format!("the standard input is no JSON: {error}")));
    }

    let kind = fields.kind.unwrap_or(Kind::Password);
    let taken: &[&str] = match kind {
        Kind::Password => &["--kind", "--username"],
        Kind::Totp => &["--kind", "--digits", "--period", "--algorithm"],
        Kind::Hotp => &["--kind", "--digits", "--counter", "--algorithm"],
        _ => &["--kind"],
    };
    refuse_other_flags("this kind", &given, taken)?;

    let digits = fields.digits.unwrap_or(6);
    let algorithm = fields.algorithm.map_or(Algorithm::Sha1, Algorithm::from);
    let secret = match kind {
        Kind::Note => Secret::Note {
            text: value.to_owned(),
        },
        Kind::ApiKey => Secret::ApiKey {
            key: value.to_owned(),
        },
        Kind::Password => Secret::Password {
            username: fields.username,
            password: value.to_owned(),
        },
        Kind::Totp => Secret::Totp {
            key: value.to_owned(),
            digits,
            period: fields.period.unwrap_or(30),
            algorithm,
        },
        Kind::Hotp => Secret::Hotp {
            key: value.to_owned(),
            digits,
            counter: fields.counter.unwrap_or(0),
            algorithm,
        },
        // A text that is no base64 of the bytes goes to the server as it came, and the server
        // refuses it, as it refuses every secret that it cannot read.
        Kind::Passkey => match bytes_of(value) {
            Some(credential) => Secret::Passkey { credential },
            None => return Ok(json!({"kind": "passkey", "credential": value})),
        },
        Kind::Seed => match bytes_of(value) {
            Some(seed) => Secret::Seed { seed },
            None => return Ok(json!({"kind": "seed", "seed": value})),
        },
    };

    Ok(json!(secret))
}

/// The bytes of a value in base64, as `show` prints them.
fn bytes_of<T: TryFrom<Vec<u8>>>(value: &str) -> Option<T> {
    let bytes = BASE64_STANDARD.decode(value).ok()?;

    T::try_from(bytes).ok()
}

/// The body of `POST /v1/generate` for the flags of `gen`.
fn recipe_from_flags(flags: RecipeFlags) -> Result<Recipe, Failure> {
    let given = [
        ("--length", flags.length.is_some()),
        ("--sets", !flags.sets.is_empty()),
        ("--mask", flags.mask.is_some()),
        ("--words", flags.words.is_some()),
        ("--separator", flags.separator.is_some()),
    ];
    let taken: &[&str] = match flags.recipe {
        RecipeName::Characters => &["--length", "--sets"],
        RecipeName::Pronounceable => &["--length"],
        RecipeName::Mask => &["--mask"],
        RecipeName::Phrase => &["--words", "--separator"],
        RecipeName::Bip39 => &["--words"],
        RecipeName::Uuid => &[],
    };
    refuse_other_flags("this recipe", &given, taken)?;

    let recipe = match flags.recipe {
        RecipeName::Characters => {
            let every_set = [
                SetFlag::Lowercase,
                SetFlag::Uppercase,
                SetFlag::Digits,
                SetFlag::Symbols,
            ];
            let sets = match flags.sets.is_empty() {
                true => every_set.to_vec(),
                false => flags.sets,
            };

            Recipe::Characters {
                length: flags.length.unwrap_or(20),
                sets: sets.into_iter().map(CharacterSet::from).collect(),
            }
        }
        RecipeName::Pronounceable => Recipe::Pronounceable {
            length: flags.length.unwrap_or(12),
        },
        RecipeName::Mask => {
            let mask = flags
                .mask
                .ok_or_else(|| Failure::usage("the recipe mask needs --mask"))?;

            Recipe::Mask { mask }
        }
        RecipeName::Phrase => Recipe::Phrase {
            words: flags.words.unwrap_or(6),
            separator: flags.separator.unwrap_or_else(|| "-".to_owned()),
        },
        RecipeName::Bip39 => Recipe::Bip39 {
            words: flags.words.unwrap_or(12),
        },
        RecipeName::Uuid => Recipe::Uuid,
    };

    Ok(recipe)
}

/// Refuses each flag that is given and that `what` does not take.
fn refuse_other_flags(what: &str, given: &[(&str, bool)], taken: &[&str]) -> Result<(), Failure> {
    for (flag, is_given) in given {
        if *is_given && !taken.contains(flag) {
            return Err(Failure::usage(format!("{what} takes no {flag}")));
        }
    }

    Ok(())
}

/// One part of a path or of a query, with every other character than a letter or a digit encoded.
fn encoded(text: &str) -> String {
    utf8_percent_encode(text, NON_ALPHANUMERIC).to_string()
}
