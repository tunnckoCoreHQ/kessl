//! The prompt: how a host asks the owner for the PIN of a locked server.

use std::future::Future;
use std::pin::Pin;

use zeroize::Zeroizing;

/// What a prompt gives the server.
///
/// The PIN is the only kind of answer today. The check of the system itself, such as a
/// fingerprint, is a later kind.
pub enum Answer {
    /// The PIN that the owner typed.
    Pin(Zeroizing<String>),
    /// No PIN: the owner canceled the prompt, or the prompt did not show.
    Nothing,
}

// @lat: [[architecture#Key abstractions#The prompt]]
/// The prompt of a host.
///
/// A locked server asks its owner through it when a request needs an entry. A host gives its own
/// prompt, such as a pinentry program on a Linux machine. A host with no screen gives none, and
/// then a locked server refuses the request.
pub trait Prompt: Send + Sync {
    /// Shows the prompt and gives what the owner answers. With `wrong_pin`, the PIN of the prompt
    /// before was wrong, and the prompt says so.
    ///
    /// The server shows one prompt at a time. It drops the future when no request waits for the
    /// answer, and then the prompt goes away.
    fn ask(&self, wrong_pin: bool) -> Pin<Box<dyn Future<Output = Answer> + Send + '_>>;
}
