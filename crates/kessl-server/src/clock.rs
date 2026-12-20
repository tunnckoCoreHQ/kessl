//! The clock: the time that a host gives the server.

/// The clock of a host.
///
/// The server reads no clock of its own and starts no timer, so the same server runs on a host
/// with another clock. A Linux machine gives its system clock.
pub trait Clock: Send + Sync {
    /// The seconds since the Unix epoch.
    fn now(&self) -> u64;
}
