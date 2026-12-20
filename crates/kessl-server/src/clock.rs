//! The clock: the time that a host gives the server.

use std::time::Duration;

// @lat: [[server#The host gives the machine#The clock]]
/// The clock of a host.
///
/// The server reads no clock of its own and starts no timer, so the same server runs on a host
/// with another clock. A Linux machine gives its system clock.
pub trait Clock: Send + Sync {
    /// The time since the Unix epoch.
    fn now(&self) -> Duration;
}
