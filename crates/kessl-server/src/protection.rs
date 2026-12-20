//! The key protection: seal and unseal the bytes of the server key.

use std::io;

// @lat: [[server#The host gives the machine#The key protection]]
/// The key protection of a host.
///
/// The server keeps only the sealed bytes while it is locked. A host gives its own protection,
/// such as `systemd-creds` on a Linux machine.
pub trait KeyProtection: Send + Sync {
    fn seal(&self, server_key: &[u8]) -> io::Result<Vec<u8>>;

    fn unseal(&self, sealed: &[u8]) -> io::Result<Vec<u8>>;
}
