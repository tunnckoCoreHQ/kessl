//! The startup of the server on a Linux machine: the flags, the storage, the key protection, the
//! clock, the timer of the idle lock, and the prompt.

mod pinentry;

use std::error::Error;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand};
use kessl_server::{Clock, KeyProtection, Prompt, Server, Tokens};
use kessl_vault::{KeyPair, Storage, Vault};
use url::Url;
use zeroize::Zeroizing;

use crate::pinentry::Pinentry;

const SERVER_KEY_FILE: &str = "server.key";
const CLIENT_TOKEN_FILE: &str = "client.token";
const BRIDGE_TOKEN_FILE: &str = "bridge.token";
const SERVER_ADDRESS_FILE: &str = "server.address";
const CREDENTIAL_NAME: &str = "kessl-server-key";
const PIN_VARIABLE: &str = "KESSL_PIN";
const LOCK_AFTER_VARIABLE: &str = "KESSL_LOCK_AFTER";
const DEFAULT_IDLE_TIME: Duration = Duration::from_secs(10 * 60);
/// How often the timer of this machine looks if the idle time of the server is over.
const IDLE_TIMER_INTERVAL: Duration = Duration::from_secs(1);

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
    /// vault starts locked, unless $KESSL_PIN holds the PIN. A locked server asks for the PIN
    /// with the pinentry program when a request needs an entry.
    Run {
        #[command(flatten)]
        settings: Settings,

        /// Lock the server after this long with no use of an entry, such as 30m or 8h. The value
        /// `never` turns the idle lock off [default: $KESSL_LOCK_AFTER, then 10m]
        #[arg(long, value_name = "TIME")]
        lock_after: Option<LockAfter>,

        /// The pinentry program that asks for the PIN of a locked server
        #[arg(long, value_name = "PROGRAM", default_value = "pinentry")]
        pinentry: PathBuf,
    },
    /// Make the server key and the tokens of a second server, and print its recipient
    ///
    /// The command makes no vault. Give the recipient to the command `add-server` of a server
    /// that holds the vault. The PIN of the new server key comes as `init` takes it.
    Join(Settings),
    /// Give the server key of another server a slot in every file of the vault
    ///
    /// The PIN of this server comes from $KESSL_PIN, else from a prompt without echo.
    AddServer {
        #[command(flatten)]
        settings: Settings,

        /// The recipient that the command `join` printed on the other server. Whoever changes
        /// it on the way gets a slot in every file
        recipient: String,
    },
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

/// What `--lock-after` and `KESSL_LOCK_AFTER` take: an idle time such as `30m`, or `never` for no
/// idle lock.
#[derive(Clone, Copy)]
struct LockAfter(Option<Duration>);

impl FromStr for LockAfter {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text == "never" {
            return Ok(Self(None));
        }

        let idle_time = humantime::parse_duration(text).map_err(|error| error.to_string())?;
        if idle_time.as_secs() == 0 {
            return Err("an idle time has one second at least, and `never` is no idle lock".into());
        }

        Ok(Self(Some(idle_time)))
    }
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
    fn now(&self) -> Duration {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Commands::Init(settings) => init(settings).await,
        Commands::Run {
            settings,
            lock_after,
            pinentry,
        } => run(settings, lock_after, &pinentry).await,
        Commands::Join(settings) => join(settings),
        Commands::AddServer {
            settings,
            recipient,
        } => add_server(settings, &recipient).await,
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

async fn run(
    settings: Settings,
    lock_after: Option<LockAfter>,
    pinentry: &Path,
) -> Result<(), Box<dyn Error>> {
    let idle_time = idle_time_from(lock_after)?;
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

    let prompt = Pinentry::find(pinentry, &settings.vault)
        .map(|pinentry| Arc::new(pinentry) as Arc<dyn Prompt>);
    let unlocks_by = match prompt {
        Some(_) => "it asks for the PIN when a request needs an entry",
        None => "`kessl unlock` unlocks it",
    };
    if prompt.is_none() {
        eprintln!(
            "kessl-server: no pinentry program {}, so a locked server asks for no PIN",
            pinentry.display()
        );
    }

    let server = Server::new(
        storage,
        Arc::new(SystemdCreds),
        Arc::new(SystemClock),
        prompt,
        sealed_server_key,
        tokens,
        idle_time,
    );
    match pin {
        Some(pin) => server.unlock(Some(&pin)).await?,
        None => eprintln!("kessl-server: the server starts locked, and {unlocks_by}"),
    }

    if idle_time.is_some() {
        tokio::spawn(idle_timer(server.clone()));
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
    refuse_server_files(dir)?;

    let no_terminal =
        "no vault yet, and no terminal to ask for a PIN: run `kessl-server init` in a terminal";
    let pin = new_pin(no_terminal)?;

    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let made = kessl_server::init(storage, &SystemdCreds, Some(&pin)).await?;
    write_server_files(dir, &made.sealed_server_key, &made.tokens)?;

    println!("{}", made.recovery_key);
    eprintln!("This is the recovery key. Keep it offline: kessl does not show it again.");

    Ok(pin)
}

fn join(settings: Settings) -> Result<(), Box<dyn Error>> {
    let dir = server_dir(settings.dir, &settings.vault)?;
    refuse_server_files(&dir)?;

    let pin = new_pin("no terminal to ask for a PIN: run `kessl-server join` in a terminal")?;

    DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    let made = kessl_server::join(&SystemdCreds, Some(&pin))?;
    write_server_files(&dir, &made.sealed_server_key, &made.tokens)?;

    println!("{}", made.recipient);
    eprintln!("This is the recipient of the new server key. It opens no file yet.");
    eprintln!("Give it to `kessl-server add-server` on a server that holds the vault.");

    Ok(())
}

async fn add_server(settings: Settings, recipient: &str) -> Result<(), Box<dyn Error>> {
    let dir = server_dir(settings.dir, &settings.vault)?;
    let storage = open_storage(settings.store, &settings.vault)?;
    let server_key = open_server_key(&dir)?;

    let vault: Vault = Vault::open(storage, &server_key).await?;
    vault.add_recipient(recipient.trim()).await?;

    eprintln!("The recipient has a slot in every file of the vault.");

    Ok(())
}

/// Stops a command that would write over a server key or a token.
fn refuse_server_files(dir: &Path) -> Result<(), Box<dyn Error>> {
    for file in [SERVER_KEY_FILE, CLIENT_TOKEN_FILE, BRIDGE_TOKEN_FILE] {
        if dir.join(file).exists() {
            return Err(format!("{} already exists", dir.join(file).display()).into());
        }
    }

    Ok(())
}

/// Writes the sealed server key and the two tokens to the folder of the server's own files.
fn write_server_files(dir: &Path, sealed_server_key: &[u8], tokens: &Tokens) -> io::Result<()> {
    write_private(&dir.join(SERVER_KEY_FILE), sealed_server_key)?;
    write_private(&dir.join(CLIENT_TOKEN_FILE), tokens.client.as_bytes())?;
    write_private(&dir.join(BRIDGE_TOKEN_FILE), tokens.bridge.as_bytes())
}

/// Opens the server key of a folder, as an unlock does. The PIN comes from the variable
/// `KESSL_PIN`, else from a prompt without echo.
fn open_server_key(dir: &Path) -> Result<KeyPair, Box<dyn Error>> {
    let file = dir.join(SERVER_KEY_FILE);
    let sealed_server_key =
        fs::read(&file).map_err(|error| format!("cannot read {}: {error}", file.display()))?;

    let pin = match pin_variable() {
        Some(pin) => pin,
        None if io::stdin().is_terminal() => Zeroizing::new(rpassword::prompt_password("PIN: ")?),
        None => return Err("no terminal to ask for the PIN: set $KESSL_PIN".into()),
    };

    Ok(kessl_server::open_server_key(
        &SystemdCreds,
        &sealed_server_key,
        Some(&pin),
    )?)
}

/// The idle time of the server: from the flag, else from the variable `KESSL_LOCK_AFTER`, else 10
/// minutes. It gives `None` for no idle lock. An empty variable counts as not set.
fn idle_time_from(flag: Option<LockAfter>) -> Result<Option<Duration>, Box<dyn Error>> {
    if let Some(LockAfter(idle_time)) = flag {
        return Ok(idle_time);
    }

    let variable = std::env::var(LOCK_AFTER_VARIABLE)
        .ok()
        .filter(|text| !text.is_empty());
    let Some(text) = variable else {
        return Ok(Some(DEFAULT_IDLE_TIME));
    };
    let LockAfter(idle_time) = text
        .parse()
        .map_err(|reason| format!("the variable {LOCK_AFTER_VARIABLE} holds {text:?}: {reason}"))?;

    Ok(idle_time)
}

/// Locks the server when its idle time is over, also when no request comes. The server looks
/// only when a request arrives, so this timer makes it look in between. Then the server key
/// leaves the memory one second after the idle time at the latest.
async fn idle_timer(server: Server) {
    loop {
        tokio::time::sleep(IDLE_TIMER_INTERVAL).await;

        if server.lock_if_idle().await {
            eprintln!("kessl-server: the idle time is over, so the server is locked");
        }
    }
}

/// The PIN in the variable `KESSL_PIN`. An empty variable counts as not set.
fn pin_variable() -> Option<Zeroizing<String>> {
    std::env::var(PIN_VARIABLE)
        .ok()
        .filter(|pin| !pin.is_empty())
        .map(Zeroizing::new)
}

/// The PIN of a new server key: from the variable, else from a prompt without echo that asks
/// twice. It refuses a PIN that the server library does not take, before the command makes a
/// file. With no variable and no terminal, it stops with the reason `no_terminal`.
fn new_pin(no_terminal: &str) -> Result<Zeroizing<String>, Box<dyn Error>> {
    if let Some(pin) = pin_variable() {
        kessl_server::check_pin(&pin)?;

        return Ok(pin);
    }
    if !io::stdin().is_terminal() {
        return Err(no_terminal.into());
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
