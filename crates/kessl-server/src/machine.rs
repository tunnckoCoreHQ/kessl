//! The pieces of the server on a Linux machine: the key protection, the clock, the prompt, the
//! socket of the vault, and the listeners. The command `kessl server` of the CLI runs them.

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::future::IntoFuture;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::net::{TcpListener, UnixListener};

pub use crate::pinentry::Pinentry;
use crate::{Clock, KeyProtection, Server, Via};

/// The name of the credential that `systemd-creds` seals the server key to.
const CREDENTIAL_NAME: &str = "kessl-server-key";

/// The key protection of a Linux machine: `systemd-creds --user`.
pub struct SystemdCreds;

impl KeyProtection for SystemdCreds {
    fn seal(&self, server_key: &[u8]) -> io::Result<Vec<u8>> {
        systemd_creds("encrypt", server_key)
    }

    fn unseal(&self, sealed: &[u8]) -> io::Result<Vec<u8>> {
        systemd_creds("decrypt", sealed)
    }
}

/// The clock of a Linux machine: the system clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
    }
}

// @lat: [[architecture#The server on a machine#The socket of the vault]]
/// Listens on the socket of a vault, in a folder that only the user of the server can open.
///
/// The second value is the lock of the socket, in the file beside it that ends in `.lock`. One
/// server of a vault holds it until its process ends. So a socket file with no holder of the lock
/// is the one of a server that stopped, and the next server removes it.
pub fn listen_on_socket(socket: &Path) -> io::Result<(UnixListener, File)> {
    let folder = socket.parent().expect("the socket is in a folder");
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(folder)?;
    // Only the user that owns a folder can set its mode. So this closes a folder that was open to
    // other users, and it fails for a folder that another user made.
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
            let reason = format!("another server listens on {}", socket.display());
            return Err(io::Error::other(reason));
        }
        Err(TryLockError::Error(error)) => return Err(error),
    }

    match fs::remove_file(socket) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let listener = UnixListener::bind(socket).map_err(|error| {
        let reason = format!("cannot listen on {}: {error}", socket.display());
        io::Error::new(error.kind(), reason)
    })?;
    eprintln!("kessl server: listening on {}", socket.display());

    Ok((listener, lock))
}

/// Listens on a TCP address too, for a client on another machine. TCP has no TLS yet.
pub async fn listen_on_tcp(address: SocketAddr) -> io::Result<TcpListener> {
    let listener = TcpListener::bind(address).await?;
    eprintln!(
        "kessl server: listening on {}, with no TLS",
        listener.local_addr()?
    );

    Ok(listener)
}

/// Answers the requests on the socket of the vault, and on a TCP address when there is one, until
/// the process gets Ctrl-C.
pub async fn serve(
    server: &Server,
    on_socket: UnixListener,
    on_tcp: Option<TcpListener>,
) -> io::Result<()> {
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
