//! The startup of the server on a Linux machine: the flags, the storage, the key protection, and
//! the clock.

use std::error::Error;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand};
use kessl_server::{Clock, KeyProtection, Server, Tokens};
use kessl_vault::Storage;
use url::Url;
use zeroize::Zeroizing;

const SERVER_KEY_FILE: &str = "server.key";
const CLIENT_TOKEN_FILE: &str = "client.token";
const BRIDGE_TOKEN_FILE: &str = "bridge.token";
const SERVER_ADDRESS_FILE: &str = "server.address";
const CREDENTIAL_NAME: &str = "kessl-server-key";
const PIN_VARIABLE: &str = "KESSL_PIN";

#[derive(Parser)]
#[command(name = "kessl-server", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Make a vault, seal the server key, and print the recovery key once
    ///
    /// The PIN comes from $KESSL_PIN, else from a prompt without echo that asks twice.
    Init(Settings),
    /// Listen, and make the vault first when there is none yet
    ///
    /// A new vault takes its PIN as `init` does, and the server starts unlocked. A server with a
    /// vault starts locked, unless $KESSL_PIN holds the PIN.
    Run(Settings),
}

#[derive(Args)]
struct Settings {
    /// The name of the vault, which picks the default folders
    #[arg(long, default_value = "default", value_parser = vault_name)]
    vault: String,

    /// The folder of the server's own files [default: $XDG_CONFIG_HOME/kessl/<VAULT>]
    #[arg(long)]
    dir: Option<PathBuf>,

    /// The storage of the vault, as a URL [default: file://$XDG_DATA_HOME/kessl/<VAULT>]
    #[arg(long)]
    store: Option<String>,

    /// The address to listen on
    #[arg(long, default_value = "127.0.0.1:7377")]
    listen: SocketAddr,
}

/// The key protection of a Linux machine: `systemd-creds --user`.
struct SystemdCreds;

impl KeyProtection for SystemdCreds {
    fn seal(&self, server_key: &[u8]) -> io::Result<Vec<u8>> {
        systemd_creds("encrypt", server_key)
    }

    fn unseal(&self, sealed: &[u8]) -> io::Result<Vec<u8>> {
        systemd_creds("decrypt", sealed)
    }
}

/// The clock of a Linux machine: the system clock.
struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs())
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Commands::Init(settings) => init(settings).await,
        Commands::Run(settings) => run(settings).await,
    };

    if let Err(error) = result {
        eprintln!("kessl-server: {error}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

async fn init(settings: Settings) -> Result<(), Box<dyn Error>> {
    let dir = server_dir(settings.dir, &settings.vault)?;
    let storage = open_storage(settings.store, &settings.vault)?;

    make_vault(&dir, storage).await?;

    Ok(())
}

async fn run(settings: Settings) -> Result<(), Box<dyn Error>> {
    let dir = server_dir(settings.dir, &settings.vault)?;
    let storage = open_storage(settings.store, &settings.vault)?;

    let pin = match dir.join(SERVER_KEY_FILE).exists() {
        true => pin_variable(),
        false => Some(make_vault(&dir, storage.clone()).await?),
    };

    let sealed_server_key = fs::read(dir.join(SERVER_KEY_FILE))?;
    let client_token = fs::read_to_string(dir.join(CLIENT_TOKEN_FILE))?;
    let bridge_token = fs::read_to_string(dir.join(BRIDGE_TOKEN_FILE))?;
    let tokens = Tokens {
        client: client_token.trim().to_owned(),
        bridge: bridge_token.trim().to_owned(),
    };

    let server = Server::new(
        storage,
        Arc::new(SystemdCreds),
        Arc::new(SystemClock),
        sealed_server_key,
        tokens,
    );
    match pin {
        Some(pin) => server.unlock(Some(&pin)).await?,
        None => eprintln!("kessl-server: the server starts locked, and `kessl unlock` unlocks it"),
    }

    let listener = tokio::net::TcpListener::bind(settings.listen).await?;
    let address = listener.local_addr()?;
    fs::write(dir.join(SERVER_ADDRESS_FILE), format!("http://{address}\n"))?;
    eprintln!("kessl-server: listening on {address}");
    axum::serve(listener, server.router())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;

    Ok(())
}

/// Makes the vault of `init`, and of a `run` that finds none: it writes the sealed server key and
/// the two tokens, and prints the recovery key once. It gives the PIN of the new vault.
///
/// The server on a Linux machine makes no vault without a PIN.
async fn make_vault(dir: &Path, storage: Storage) -> Result<Zeroizing<String>, Box<dyn Error>> {
    for file in [SERVER_KEY_FILE, CLIENT_TOKEN_FILE, BRIDGE_TOKEN_FILE] {
        if dir.join(file).exists() {
            return Err(format!("{} already exists", dir.join(file).display()).into());
        }
    }

    let pin = new_pin()?;

    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let made = kessl_server::init(storage, &SystemdCreds, Some(&pin)).await?;
    write_private(&dir.join(SERVER_KEY_FILE), &made.sealed_server_key)?;
    write_private(&dir.join(CLIENT_TOKEN_FILE), made.tokens.client.as_bytes())?;
    write_private(&dir.join(BRIDGE_TOKEN_FILE), made.tokens.bridge.as_bytes())?;

    println!("{}", made.recovery_key);
    eprintln!("This is the recovery key. Keep it offline: kessl does not show it again.");

    Ok(pin)
}

/// The PIN in the variable `KESSL_PIN`. An empty variable counts as not set.
fn pin_variable() -> Option<Zeroizing<String>> {
    std::env::var(PIN_VARIABLE)
        .ok()
        .filter(|pin| !pin.is_empty())
        .map(Zeroizing::new)
}

/// The PIN of a new vault: from the variable, else from a prompt without echo that asks twice.
/// It refuses a PIN that the server library does not take, before the command makes a file.
fn new_pin() -> Result<Zeroizing<String>, Box<dyn Error>> {
    if let Some(pin) = pin_variable() {
        kessl_server::check_pin(&pin)?;

        return Ok(pin);
    }
    if !io::stdin().is_terminal() {
        let reason =
            "no vault yet, and no terminal to ask for a PIN: run `kessl-server init` in a terminal";
        return Err(reason.into());
    }

    let pin = Zeroizing::new(rpassword::prompt_password("New PIN: ")?);
    kessl_server::check_pin(&pin)?;
    let again = Zeroizing::new(rpassword::prompt_password("New PIN again: ")?);
    if *pin != *again {
        return Err("the two PINs are not the same".into());
    }

    Ok(pin)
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

fn server_dir(flag: Option<PathBuf>, vault: &str) -> Result<PathBuf, Box<dyn Error>> {
    match flag {
        Some(dir) => Ok(dir),
        None => Ok(xdg_home("XDG_CONFIG_HOME", ".config")?
            .join("kessl")
            .join(vault)),
    }
}

fn open_storage(flag: Option<String>, vault: &str) -> Result<Storage, Box<dyn Error>> {
    let url = match flag {
        Some(url) => url,
        None => {
            let folder = xdg_home("XDG_DATA_HOME", ".local/share")?
                .join("kessl")
                .join(vault);

            // The folder as plain text in a URL ends at a `#` or a `?`, and its `%41` reads as `A`.
            Url::from_file_path(&folder)
                .map_err(|()| format!("{} is no absolute folder", folder.display()))?
                .into()
        }
    };

    Ok(kessl_vault::storage_from_url(&url, std::env::vars())?)
}

fn xdg_home(variable: &str, fallback: &str) -> Result<PathBuf, Box<dyn Error>> {
    if let Some(folder) = std::env::var_os(variable).filter(|folder| !folder.is_empty()) {
        return Ok(PathBuf::from(folder));
    }

    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;

    Ok(PathBuf::from(home).join(fallback))
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;

    file.write_all(bytes)
}

fn systemd_creds(action: &str, input: &[u8]) -> io::Result<Vec<u8>> {
    let mut child = Command::new("systemd-creds")
        .args(["--user", action])
        .arg(format!("--name={CREDENTIAL_NAME}"))
        .args(["-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .expect("the standard input is a pipe")
        .write_all(input)?;

    let output = child.wait_with_output()?;
    if !output.status.success() {
        let reason = String::from_utf8_lossy(&output.stderr);
        return Err(io::Error::other(format!(
            "systemd-creds {action} failed: {}",
            reason.trim()
        )));
    }

    Ok(output.stdout)
}
