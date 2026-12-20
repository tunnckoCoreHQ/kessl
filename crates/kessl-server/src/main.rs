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
const PASSPHRASE_VARIABLE: &str = "KESSL_PASSPHRASE";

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
    /// The passphrase comes from $KESSL_PASSPHRASE, else from a standard input that is no
    /// terminal, else from a prompt without echo.
    Init {
        #[command(flatten)]
        settings: Settings,

        /// Make a vault that the machine alone unlocks, with no passphrase
        #[arg(long)]
        no_passphrase: bool,
    },
    /// Open the vault and listen. A vault with a passphrase starts locked unless
    /// $KESSL_PASSPHRASE holds it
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
        Commands::Init {
            settings,
            no_passphrase,
        } => init(settings, no_passphrase).await,
        Commands::Run(settings) => run(settings).await,
    };

    if let Err(error) = result {
        eprintln!("kessl-server: {error}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

async fn init(settings: Settings, no_passphrase: bool) -> Result<(), Box<dyn Error>> {
    let dir = server_dir(settings.dir, &settings.vault)?;
    let storage = open_storage(settings.store, &settings.vault)?;

    DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    for file in [SERVER_KEY_FILE, CLIENT_TOKEN_FILE, BRIDGE_TOKEN_FILE] {
        if dir.join(file).exists() {
            return Err(format!("{} already exists", dir.join(file).display()).into());
        }
    }

    let passphrase = match no_passphrase {
        true => None,
        false => Some(new_passphrase()?),
    };

    let made = kessl_server::init(
        storage,
        &SystemdCreds,
        passphrase.as_ref().map(|p| p.as_str()),
    )
    .await?;
    write_private(&dir.join(SERVER_KEY_FILE), &made.sealed_server_key)?;
    write_private(&dir.join(CLIENT_TOKEN_FILE), made.tokens.client.as_bytes())?;
    write_private(&dir.join(BRIDGE_TOKEN_FILE), made.tokens.bridge.as_bytes())?;

    println!("{}", made.recovery_key);
    eprintln!("This is the recovery key. Keep it offline: kessl does not show it again.");

    Ok(())
}

async fn run(settings: Settings) -> Result<(), Box<dyn Error>> {
    let dir = server_dir(settings.dir, &settings.vault)?;
    let storage = open_storage(settings.store, &settings.vault)?;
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
    match passphrase_variable() {
        Some(passphrase) => server.unlock(Some(&passphrase)).await?,
        None => match server.unlock(None).await {
            Err(kessl_server::Error::PassphraseNeeded) => {
                eprintln!("kessl-server: the vault has a passphrase, so the server starts locked");
            }
            unlocked => unlocked?,
        },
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

/// The passphrase in the variable `KESSL_PASSPHRASE`. An empty variable counts as not set.
fn passphrase_variable() -> Option<Zeroizing<String>> {
    std::env::var(PASSPHRASE_VARIABLE)
        .ok()
        .filter(|passphrase| !passphrase.is_empty())
        .map(Zeroizing::new)
}

/// The passphrase of a new vault: from the variable, else from a standard input that is no
/// terminal, else from a prompt without echo that asks twice.
fn new_passphrase() -> Result<Zeroizing<String>, Box<dyn Error>> {
    if let Some(passphrase) = passphrase_variable() {
        return Ok(passphrase);
    }

    let stdin = io::stdin();
    if !stdin.is_terminal() {
        let input = Zeroizing::new(io::read_to_string(stdin)?);
        let passphrase = input.strip_suffix('\n').unwrap_or(&input);
        if passphrase.is_empty() {
            return Err(
                "the standard input holds no passphrase: give one, or use --no-passphrase".into(),
            );
        }

        return Ok(Zeroizing::new(passphrase.to_owned()));
    }

    let passphrase = Zeroizing::new(rpassword::prompt_password("Passphrase: ")?);
    let again = Zeroizing::new(rpassword::prompt_password("Passphrase again: ")?);
    if passphrase.is_empty() {
        return Err("the passphrase is empty: give one, or use --no-passphrase".into());
    }
    if *passphrase != *again {
        return Err("the two passphrases are not the same".into());
    }

    Ok(passphrase)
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
