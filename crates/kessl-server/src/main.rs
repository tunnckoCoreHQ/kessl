//! The startup of the server on a Linux machine: the settings, the storage, the key protection, the
//! clock, the timer of the idle lock, the prompt, and the listeners.

mod pinentry;

use std::error::Error;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::future::IntoFuture;
use std::io::{self, IsTerminal, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand};
use kessl_core::settings::{Environment, Machine, Program, Setting};
use kessl_core::vault::{KeyPair, Storage, Vault};
use kessl_server::{
    Client, ClientAccess, Clients, Clock, KeyProtection, Opener, Prompt, Server, Via,
};
use qrcode::render::unicode::Dense1x2;
use tokio::net::{TcpListener, UnixListener};
use zeroize::Zeroizing;

use crate::pinentry::Pinentry;

const SERVER_KEY_FILE: &str = "server.key";
const CREDENTIAL_NAME: &str = "kessl-server-key";
const PIN_VARIABLE: &str = "KESSL_PIN";
const NEW_PIN_VARIABLE: &str = "KESSL_NEW_PIN";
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
    #[command(after_help = kessl_core::settings::HELP)]
    Init(Flags),
    /// Listen, and make the vault first when there is none yet
    ///
    /// A new vault takes its PIN as `init` does, and the server starts unlocked. A server with a
    /// vault starts locked, unless $KESSL_PIN holds the PIN. A locked server asks for the PIN
    /// with the pinentry program when a request needs an entry, and every server asks for it there
    /// for each new service key.
    #[command(after_help = kessl_core::settings::HELP)]
    Run {
        #[command(flatten)]
        flags: Flags,

        /// Lock the server after this long with no use of an entry, such as 30m or 8h. The value
        /// `never` turns the idle lock off [default: 10m]
        #[arg(long, value_name = "TIME")]
        lock_after: Option<String>,

        /// The pinentry program that asks for the PIN of a locked server and of each new service
        /// key [default: pinentry]
        #[arg(long, value_name = "PROGRAM")]
        pinentry: Option<String>,
    },
    /// Make the server key of a second server, and print its recipient
    ///
    /// The command makes no vault. Give the recipient to the command `add-server` of a server
    /// that holds the vault. The PIN of the new server key comes as `init` takes it.
    #[command(after_help = kessl_core::settings::HELP)]
    Join(Flags),
    /// Give the server key of another server a slot in every file of the vault
    ///
    /// The PIN of this server comes from $KESSL_PIN, else from a prompt without echo.
    #[command(after_help = kessl_core::settings::HELP)]
    AddServer {
        #[command(flatten)]
        flags: Flags,

        /// The recipient that the command `join` printed on the other server. Whoever changes
        /// it on the way gets a slot in every file
        recipient: String,
    },
    /// Give this server a new server key, with the recovery key
    ///
    /// The recovery key comes from a standard input that is no terminal, else from a prompt
    /// without echo. The new PIN comes from $KESSL_NEW_PIN, else from a prompt without echo that
    /// asks twice. The command prints the recipient of the new server key first. Stop the server
    /// of this vault first.
    #[command(after_help = kessl_core::settings::HELP)]
    Recover {
        #[command(flatten)]
        flags: Flags,

        /// The recipient of the server key to replace. A vault with one server key needs none
        #[arg(long, value_name = "RECIPIENT")]
        replace: Option<String>,
    },
    /// Give this server a new server key, with its current server key
    ///
    /// The PIN comes from $KESSL_PIN, else from a prompt without echo. The new PIN comes from
    /// $KESSL_NEW_PIN, else from a prompt without echo that asks twice. The command prints the
    /// recipient of the new server key first. Stop the server of this vault first.
    #[command(after_help = kessl_core::settings::HELP)]
    Rotate(Flags),
    /// Change the PIN of the vault
    ///
    /// The PIN comes from $KESSL_PIN, else from a prompt without echo. The new PIN comes from
    /// $KESSL_NEW_PIN, else from a prompt without echo that asks twice.
    #[command(after_help = kessl_core::settings::HELP)]
    Pin(Flags),
    /// Copy the files of the vault both ways between its storage and another storage
    ///
    /// Of two files of one entry, the one with the later time inside wins, and a delete mark
    /// wins over an entry of the same time. The PIN of this server comes from $KESSL_PIN, else
    /// from a prompt without echo.
    #[command(after_help = kessl_core::settings::HELP)]
    Copy {
        #[command(flatten)]
        flags: Flags,

        /// The other storage, as a URL, such as s3://bucket/folder. A storage with the S3 API
        /// takes its settings from the AWS_* variables
        other: String,
    },
    /// List the clients of the vault, or add or remove one
    ///
    /// With no command, it prints one line for each client: its id, its name, its access, and
    /// `paired` or `waiting`. A running server takes each change at once.
    #[command(after_help = kessl_core::settings::HELP)]
    Clients {
        #[command(flatten)]
        flags: Flags,

        #[command(subcommand)]
        command: Option<ClientsCommand>,
    },
}

#[derive(Subcommand)]
enum ClientsCommand {
    /// Print a pairing URL for a new client, which works once, for ten minutes
    Add {
        /// The name of the new client
        name: String,

        /// What the client may ask: `full` is every request, and `sign` is only the requests of a
        /// security key
        #[arg(long, value_parser = access)]
        access: ClientAccess,

        /// The address of the server as the new client reaches it [default: http://<LISTEN>]
        #[arg(long)]
        address: Option<String>,
    },
    /// Remove a client by its id or its name, so its client token stops working at once
    Rm { client: String },
}

/// The flag of each setting that every command takes.
#[derive(Args)]
struct Flags {
    /// The name of the vault, which picks the default folders [default: default]
    #[arg(long, global = true)]
    vault: Option<String>,

    /// The folder of the vault: config.toml and the server's own files [default: $XDG_CONFIG_HOME/kessl/<VAULT>]
    #[arg(long, global = true)]
    dir: Option<String>,

    /// The storage of the vault, as a URL [default: file://$XDG_DATA_HOME/kessl/<VAULT>]
    #[arg(long, global = true)]
    store: Option<String>,

    /// A TCP address to listen on too, for a client on another machine. TCP has no TLS yet [default: only the socket $XDG_RUNTIME_DIR/kessl/<VAULT>.sock]
    #[arg(long, global = true)]
    listen: Option<String>,
}

impl Flags {
    /// The settings of the server on this machine. `of_the_command` holds the flags that one
    /// command alone takes.
    fn settings(
        self,
        of_the_command: Vec<(Setting, Option<String>)>,
    ) -> Result<Machine, kessl_core::settings::Error> {
        let of_every_command = [
            (Setting::Vault, self.vault),
            (Setting::Dir, self.dir),
            (Setting::Store, self.store),
            (Setting::Listen, self.listen),
        ];
        let flags = of_every_command.into_iter().chain(of_the_command);

        Machine::load(Program::Server, flags, Environment::of_process()?)
    }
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
        Commands::Init(flags) => init(flags).await,
        Commands::Run {
            flags,
            lock_after,
            pinentry,
        } => run(flags, lock_after, pinentry).await,
        Commands::Join(flags) => join(flags),
        Commands::AddServer { flags, recipient } => add_server(flags, &recipient).await,
        Commands::Recover { flags, replace } => recover(flags, replace).await,
        Commands::Rotate(flags) => rotate(flags).await,
        Commands::Pin(flags) => pin(flags),
        Commands::Copy { flags, other } => copy(flags, &other).await,
        Commands::Clients { flags, command } => clients(flags, command).await,
    };

    if let Err(error) = result {
        eprintln!("kessl-server: {error}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

async fn init(flags: Flags) -> Result<(), Box<dyn Error>> {
    let settings = flags.settings(Vec::new())?;
    let dir = PathBuf::from(settings.get(Setting::Dir)?.text);
    let storage = open_storage(&settings)?;

    make_vault(&dir, storage).await?;

    Ok(())
}

async fn run(
    flags: Flags,
    lock_after: Option<String>,
    pinentry: Option<String>,
) -> Result<(), Box<dyn Error>> {
    let of_run = vec![
        (Setting::LockAfter, lock_after),
        (Setting::Pinentry, pinentry),
    ];
    let settings = flags.settings(of_run)?;
    let LockAfter(idle_time) = settings.get(Setting::LockAfter)?.parse()?;
    let pinentry = PathBuf::from(settings.get(Setting::Pinentry)?.text);
    let listen: Option<SocketAddr> = match settings.get(Setting::Listen) {
        Ok(address) => Some(address.parse()?),
        Err(kessl_core::settings::Error::OnlySocket) => None,
        Err(error) => return Err(error.into()),
    };
    let socket = settings.socket()?;
    let dir = PathBuf::from(settings.get(Setting::Dir)?.text);
    let storage = open_storage(&settings)?;

    let pin = match dir.join(SERVER_KEY_FILE).exists() {
        true => pin_variable(PIN_VARIABLE),
        false => Some(make_vault(&dir, storage.clone()).await?),
    };

    let sealed_server_key = fs::read(dir.join(SERVER_KEY_FILE))?;

    let prompt = Pinentry::find(&pinentry, &settings.vault().text)
        .map(|pinentry| Arc::new(pinentry) as Arc<dyn Prompt>);
    let unlocks_by = match prompt {
        Some(_) => "it asks for the PIN when a request needs an entry",
        None => "`kessl unlock` unlocks it",
    };
    if prompt.is_none() {
        eprintln!(
            "kessl-server: no pinentry program {}, so a locked server asks for no PIN, and a new \
             service key takes the PIN from the client",
            pinentry.display()
        );
    }

    let server = Server::new(
        storage,
        Arc::new(SystemdCreds),
        Arc::new(SystemClock),
        prompt,
        sealed_server_key,
        idle_time,
    );
    match pin {
        Some(pin) => server.unlock(Some(&pin)).await?,
        None => eprintln!("kessl-server: the server starts locked, and {unlocks_by}"),
    }

    if idle_time.is_some() {
        tokio::spawn(idle_timer(server.clone()));
    }

    let (on_socket, _socket_lock) = listen_on_socket(&socket)?;
    let on_tcp = match listen {
        Some(address) => Some(listen_on_tcp(address).await?),
        None => None,
    };

    let until_ctrl_c = || async {
        let _ = tokio::signal::ctrl_c().await;
    };

    let socket_serves =
        axum::serve(on_socket, server.router(Via::Socket)).with_graceful_shutdown(until_ctrl_c());
    match on_tcp {
        None => socket_serves.await?,
        Some(on_tcp) => {
            let tcp_serves = axum::serve(on_tcp, server.router(Via::Network))
                .with_graceful_shutdown(until_ctrl_c());
            tokio::try_join!(socket_serves.into_future(), tcp_serves.into_future())?;
        }
    }

    Ok(())
}

/// The command `clients`: the owner at the server binary lists the clients of the vault, asks for
/// a pairing code for a new one, or removes one. It needs no running server and no PIN, because
/// the clients are plain files in the storage.
async fn clients(flags: Flags, command: Option<ClientsCommand>) -> Result<(), Box<dyn Error>> {
    let settings = flags.settings(Vec::new())?;
    let dir = PathBuf::from(settings.get(Setting::Dir)?.text);
    if !dir.join(SERVER_KEY_FILE).exists() {
        return Err(format!("{} holds no vault", dir.display()).into());
    }
    let storage = open_storage(&settings)?;
    let clients = Clients::new(storage, Arc::new(SystemClock));

    match command {
        None => list_clients(&clients).await,
        Some(ClientsCommand::Add {
            name,
            access,
            address,
        }) => {
            // A client on this machine pairs itself over the socket, so a pairing URL is for a
            // client that reaches a TCP address.
            let address = match (address, settings.get(Setting::Listen)) {
                (Some(address), _) => address,
                (None, Ok(listen)) => {
                    let listen: SocketAddr = listen.parse()?;
                    // A client cannot reach an address that names every interface.
                    if listen.ip().is_unspecified() {
                        let reason = "the server listens on every interface: give `--address` \
                            with an address that the new client reaches";
                        return Err(reason.into());
                    }

                    format!("http://{listen}")
                }
                (None, Err(kessl_core::settings::Error::OnlySocket)) => {
                    let reason = "the server listens only on its socket, and a client on this \
                        machine pairs itself there: give `--address` with an address that the \
                        new client reaches";
                    return Err(reason.into());
                }
                (None, Err(error)) => return Err(error.into()),
            };

            add_client(&clients, &name, access, &address).await
        }
        Some(ClientsCommand::Rm { client }) => remove_client(&clients, &client).await,
    }
}

async fn list_clients(clients: &Clients) -> Result<(), Box<dyn Error>> {
    for client in clients.list().await? {
        let access = match client.access {
            ClientAccess::Full => "full",
            ClientAccess::Sign => "sign",
        };
        let state = match client.paired {
            Some(_) => "paired",
            None => "waiting",
        };

        println!("{}\t{}\t{access}\t{state}", client.id, client.name);
    }

    Ok(())
}

/// Prints the pairing URL of a new client on the standard output, and its QR code on a standard
/// error that is a terminal, for a phone.
async fn add_client(
    clients: &Clients,
    name: &str,
    access: ClientAccess,
    address: &str,
) -> Result<(), Box<dyn Error>> {
    let made = clients.pairing_code(name, access).await?;
    let url = format!("{}/#{}", address.trim().trim_end_matches('/'), made.code);

    println!("{url}");
    if io::stderr().is_terminal() {
        let qr_code = qrcode::QrCode::new(&url)?;
        eprintln!("{}", qr_code.render::<Dense1x2>().build());
    }
    eprintln!(
        "This pairing URL works once, for ten minutes: `kessl pair <URL>`, or `kessl bridge pair <URL>`."
    );

    Ok(())
}

/// Removes the client with this id, or the one client with this name.
async fn remove_client(clients: &Clients, client: &str) -> Result<(), Box<dyn Error>> {
    let listed = clients.list().await?;
    let with_id = listed.iter().find(|listed| listed.id == client);
    let with_name: Vec<&Client> = listed
        .iter()
        .filter(|listed| listed.name == client)
        .collect();

    let found = match (with_id, with_name.as_slice()) {
        (Some(found), _) => found,
        (None, [found]) => found,
        (None, []) => return Err(format!("the vault has no client {client}").into()),
        (None, several) => {
            let ids: Vec<&str> = several.iter().map(|client| client.id.as_str()).collect();
            let reason = format!(
                "{} clients have the name {client}. Pick one by its id: {}",
                ids.len(),
                ids.join(", ")
            );
            return Err(reason.into());
        }
    };
    clients.remove(&found.id).await?;

    Ok(())
}

fn access(text: &str) -> Result<ClientAccess, &'static str> {
    match text {
        "full" => Ok(ClientAccess::Full),
        "sign" => Ok(ClientAccess::Sign),
        _ => Err("an access is `full` or `sign`"),
    }
}

// @lat: [[architecture#The server on a machine#Making a vault]]
/// Makes the vault of `init`, and of a `run` that finds none: it writes the sealed server key, and
/// prints the recovery key once. It gives the PIN of the new vault.
///
/// The server on a Linux machine makes no vault without a PIN.
async fn make_vault(dir: &Path, storage: Storage) -> Result<Zeroizing<String>, Box<dyn Error>> {
    refuse_server_key(dir)?;

    let no_terminal =
        "no vault yet, and no terminal to ask for a PIN: run `kessl-server init` in a terminal";
    let pin = new_pin(PIN_VARIABLE, no_terminal)?;

    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let made = kessl_server::init(storage, &SystemdCreds, Some(&pin)).await?;
    write_private(&dir.join(SERVER_KEY_FILE), &made.sealed_server_key)?;

    println!("{}", made.recovery_key);
    eprintln!("This is the recovery key. Keep it offline: kessl does not show it again.");

    Ok(pin)
}

fn join(flags: Flags) -> Result<(), Box<dyn Error>> {
    let settings = flags.settings(Vec::new())?;
    let dir = PathBuf::from(settings.get(Setting::Dir)?.text);
    refuse_server_key(&dir)?;

    let pin = new_pin(
        PIN_VARIABLE,
        "no terminal to ask for a PIN: run `kessl-server join` in a terminal",
    )?;

    DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    let made = kessl_server::join(&SystemdCreds, Some(&pin))?;
    write_private(&dir.join(SERVER_KEY_FILE), &made.sealed_server_key)?;

    println!("{}", made.recipient);
    eprintln!("This is the recipient of the new server key. It opens no file yet.");
    eprintln!("Give it to `kessl-server add-server` on a server that holds the vault.");

    Ok(())
}

async fn add_server(flags: Flags, recipient: &str) -> Result<(), Box<dyn Error>> {
    let settings = flags.settings(Vec::new())?;
    let dir = PathBuf::from(settings.get(Setting::Dir)?.text);
    let storage = open_storage(&settings)?;
    let server_key = open_server_key(&dir)?;

    let vault: Vault = Vault::open(storage, &server_key).await?;
    vault.add_recipient(recipient.trim()).await?;

    eprintln!("The recipient has a slot in every file of the vault.");

    Ok(())
}

async fn recover(flags: Flags, replace: Option<String>) -> Result<(), Box<dyn Error>> {
    let recovery_key = secret_from_input("Recovery key: ", "recovery key")?;
    let opener = Opener::RecoveryKey {
        key: KeyPair::from_text(recovery_key.trim())?,
        replaces: replace.map(|recipient| recipient.trim().to_owned()),
    };

    replace_server_key(flags.settings(Vec::new())?, opener).await
}

async fn rotate(flags: Flags) -> Result<(), Box<dyn Error>> {
    let settings = flags.settings(Vec::new())?;
    let dir = PathBuf::from(settings.get(Setting::Dir)?.text);
    let opener = Opener::ServerKey(open_server_key(&dir)?);

    replace_server_key(settings, opener).await
}

/// The work of `recover` and of `rotate`, which differ only in the key that opens the vault.
///
/// It prints the recipient of the new server key before the vault changes. A run that stops
/// halfway leaves that recipient in the slot, and `recover --replace` with it finishes the work.
async fn replace_server_key(settings: Machine, opener: Opener) -> Result<(), Box<dyn Error>> {
    let dir = PathBuf::from(settings.get(Setting::Dir)?.text);
    let storage = open_storage(&settings)?;

    let pin = new_pin(
        NEW_PIN_VARIABLE,
        "no terminal to ask for a new PIN: give it in $KESSL_NEW_PIN",
    )?;
    let server_key = KeyPair::generate();
    println!("{}", server_key.recipient());

    DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    let made =
        kessl_server::replace_server_key(storage, &SystemdCreds, opener, &server_key, Some(&pin))
            .await?;
    replace_private(&dir.join(SERVER_KEY_FILE), &made.sealed_server_key)?;

    eprintln!("This is the recipient of the new server key. The old server key opens no file.");
    eprintln!("The paired clients stay, because the storage keeps them.");
    eprintln!("Start the server of the vault again, and make its service keys again.");

    Ok(())
}

fn pin(flags: Flags) -> Result<(), Box<dyn Error>> {
    let settings = flags.settings(Vec::new())?;
    let dir = PathBuf::from(settings.get(Setting::Dir)?.text);
    let server_key = open_server_key(&dir)?;

    let pin = new_pin(
        NEW_PIN_VARIABLE,
        "no terminal to ask for a new PIN: give it in $KESSL_NEW_PIN",
    )?;
    let sealed_server_key = kessl_server::seal_server_key(&SystemdCreds, &server_key, Some(&pin))?;
    replace_private(&dir.join(SERVER_KEY_FILE), &sealed_server_key)?;

    eprintln!("The vault has its new PIN.");
    eprintln!("A server that runs now takes the old PIN until it starts again.");

    Ok(())
}

async fn copy(flags: Flags, other: &str) -> Result<(), Box<dyn Error>> {
    let settings = flags.settings(Vec::new())?;
    let dir = PathBuf::from(settings.get(Setting::Dir)?.text);
    let storage = open_storage(&settings)?;
    let other = kessl_core::vault::storage_from_url(other, std::env::vars())?;
    let server_key = open_server_key(&dir)?;

    let vault: Vault = Vault::open(storage, &server_key).await?;
    let copied = vault.copy_with(&other).await?;

    eprintln!(
        "Files that went to the other storage: {}. Files that came from it: {}.",
        copied.to_other, copied.from_other
    );

    Ok(())
}

/// Stops a command that would write over a server key.
fn refuse_server_key(dir: &Path) -> Result<(), Box<dyn Error>> {
    let server_key = dir.join(SERVER_KEY_FILE);
    if server_key.exists() {
        return Err(format!("{} already exists", server_key.display()).into());
    }

    Ok(())
}

/// Opens the server key of a folder, as an unlock does. The PIN comes from the variable
/// `KESSL_PIN`, else from a prompt without echo.
fn open_server_key(dir: &Path) -> Result<KeyPair, Box<dyn Error>> {
    let file = dir.join(SERVER_KEY_FILE);
    let sealed_server_key =
        fs::read(&file).map_err(|error| format!("cannot read {}: {error}", file.display()))?;

    let pin = match pin_variable(PIN_VARIABLE) {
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

// @lat: [[architecture#The server on a machine#Running]]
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

// @lat: [[architecture#The server on a machine#The socket of the vault]]
/// Listens on the socket of a vault, in a folder that only the user of the server can open.
///
/// The second value is the lock of the socket, in the file beside it that ends in `.lock`. One
/// server of a vault holds it until its process ends. So a socket file with no holder of the lock
/// is the one of a server that stopped, and the next server removes it.
fn listen_on_socket(socket: &Path) -> Result<(UnixListener, File), Box<dyn Error>> {
    let folder = socket.parent().expect("the socket is in a folder");
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(folder)?;
    // Only the owner of a folder can set its mode. So this closes a folder that was open to other
    // users, and it fails for a folder that another user made.
    fs::set_permissions(folder, Permissions::from_mode(0o700))?;

    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(socket.with_extension("lock"))?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            return Err(format!("another server listens on {}", socket.display()).into());
        }
        Err(TryLockError::Error(error)) => return Err(error.into()),
    }

    match fs::remove_file(socket) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    let listener = UnixListener::bind(socket)
        .map_err(|error| format!("cannot listen on {}: {error}", socket.display()))?;
    eprintln!("kessl-server: listening on {}", socket.display());

    Ok((listener, lock))
}

async fn listen_on_tcp(address: SocketAddr) -> io::Result<TcpListener> {
    let listener = TcpListener::bind(address).await?;
    eprintln!(
        "kessl-server: listening on {}, with no TLS",
        listener.local_addr()?
    );

    Ok(listener)
}

/// The PIN in a variable. An empty variable counts as not set.
fn pin_variable(name: &str) -> Option<Zeroizing<String>> {
    std::env::var(name)
        .ok()
        .filter(|pin| !pin.is_empty())
        .map(Zeroizing::new)
}

/// The PIN of a new server key: from the variable, else from a prompt without echo that asks
/// twice. It refuses a PIN that the server library does not take, before the command makes a
/// file. With no variable and no terminal, it stops with the reason `no_terminal`.
fn new_pin(variable: &str, no_terminal: &str) -> Result<Zeroizing<String>, Box<dyn Error>> {
    if let Some(pin) = pin_variable(variable) {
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

/// A secret that the owner gives: all of a standard input that is no terminal, without one line
/// end, else the answer to a prompt without echo.
fn secret_from_input(prompt: &str, name: &str) -> Result<Zeroizing<String>, Box<dyn Error>> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return Ok(Zeroizing::new(rpassword::prompt_password(prompt)?));
    }

    let input = Zeroizing::new(io::read_to_string(stdin)?);
    let secret = input.strip_suffix('\n').unwrap_or(&input);
    if secret.is_empty() {
        return Err(format!("the standard input holds no {name}").into());
    }

    Ok(Zeroizing::new(secret.to_owned()))
}

fn open_storage(settings: &Machine) -> Result<Storage, kessl_core::settings::Error> {
    let url = settings.get(Setting::Store)?;

    kessl_core::vault::storage_from_url(&url.text, std::env::vars())
        .map_err(|error| url.refused(error))
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;

    file.write_all(bytes)
}

/// Writes a file of the server folder in place of the one that is there. The folder holds the
/// old file or the new one, and never half a file.
fn replace_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut new_path = path.as_os_str().to_owned();
    new_path.push(".new");

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&new_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;

    fs::rename(&new_path, path)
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
