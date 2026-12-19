//! The startup of the server on a Linux machine: the flags, the storage, and the key protection.

use std::error::Error;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use kessl_server::{KeyProtection, Server};
use object_store::ObjectStore;
use object_store::prefix::PrefixStore;
use url::Url;

const SERVER_KEY_FILE: &str = "server.key";
const CLIENT_TOKEN_FILE: &str = "client.token";
const CREDENTIAL_NAME: &str = "kessl-server-key";

#[derive(Parser)]
#[command(name = "kessl-server", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Make a vault, seal the server key, and print the recovery key once
    Init(Settings),
    /// Unseal the server key, open the vault, and listen
    Run(Settings),
}

#[derive(Args)]
struct Settings {
    /// The folder of the server's own files [default: $XDG_CONFIG_HOME/kessl]
    #[arg(long)]
    dir: Option<PathBuf>,

    /// The storage of the vault, as a URL [default: file://$XDG_DATA_HOME/kessl]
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
    let dir = server_dir(settings.dir)?;
    let store = open_store(settings.store)?;

    DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    for file in [SERVER_KEY_FILE, CLIENT_TOKEN_FILE] {
        if dir.join(file).exists() {
            return Err(format!("{} already exists", dir.join(file).display()).into());
        }
    }

    let made = kessl_server::init(store, &SystemdCreds).await?;
    write_private(&dir.join(SERVER_KEY_FILE), &made.sealed_server_key)?;
    write_private(&dir.join(CLIENT_TOKEN_FILE), made.client_token.as_bytes())?;

    println!("{}", made.recovery_key);
    eprintln!("This is the recovery key. Keep it offline: kessl does not show it again.");

    Ok(())
}

async fn run(settings: Settings) -> Result<(), Box<dyn Error>> {
    let dir = server_dir(settings.dir)?;
    let store = open_store(settings.store)?;
    let sealed_server_key = fs::read(dir.join(SERVER_KEY_FILE))?;
    let client_token = fs::read_to_string(dir.join(CLIENT_TOKEN_FILE))?;

    let server = Server::new(
        store,
        Arc::new(SystemdCreds),
        sealed_server_key,
        client_token.trim().to_owned(),
    );
    server.unlock().await?;

    let listener = tokio::net::TcpListener::bind(settings.listen).await?;
    eprintln!("kessl-server: listening on {}", listener.local_addr()?);
    axum::serve(listener, server.router())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;

    Ok(())
}

fn server_dir(flag: Option<PathBuf>) -> Result<PathBuf, Box<dyn Error>> {
    match flag {
        Some(dir) => Ok(dir),
        None => Ok(xdg_home("XDG_CONFIG_HOME", ".config")?.join("kessl")),
    }
}

fn open_store(flag: Option<String>) -> Result<Arc<dyn ObjectStore>, Box<dyn Error>> {
    let url = match flag {
        Some(url) => Url::parse(&url)?,
        None => {
            let folder = xdg_home("XDG_DATA_HOME", ".local/share")?.join("kessl");
            Url::from_file_path(&folder)
                .map_err(|()| format!("{} is not an absolute path", folder.display()))?
        }
    };
    let (store, prefix) = object_store::parse_url(&url)?;

    Ok(Arc::new(PrefixStore::new(store, prefix)))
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
