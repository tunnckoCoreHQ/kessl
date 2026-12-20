//! The prompt: how a host asks the owner for the PIN, to unlock a locked server or to confirm a
//! new service key.

use std::future::Future;
use std::pin::Pin;

use kessl_core::vault::Access;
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

/// Why the server asks the owner for the PIN. The prompt says it to the owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason<'a> {
    /// A request needs an entry, and the server is locked. The PIN unlocks the server.
    Unlock,
    /// A client asks for a new service key. The PIN confirms that key alone, and the server
    /// stays locked or unlocked as it is.
    NewServiceKey { name: &'a str, access: Access },
}

// @lat: [[architecture#Key abstractions#The prompt]]
/// The prompt of a host.
///
/// The server asks its owner through it when a request needs an entry and the server is locked,
/// and for each new service key. A host gives its own prompt, such as a pinentry program on a
/// Linux machine. A host with no screen gives none: then a locked server refuses the request,
/// and a new service key needs the PIN in the request.
pub trait Prompt: Send + Sync {
    /// Shows the prompt with its reason, and gives what the owner answers. With `wrong_pin`, the
    /// PIN of the prompt before was wrong, and the prompt says so.
    ///
    /// The server shows one prompt at a time. It drops the future when no request waits for the
    /// answer, and then the prompt goes away.
    fn ask<'a>(
        &'a self,
        reason: Reason<'a>,
        wrong_pin: bool,
    ) -> Pin<Box<dyn Future<Output = Answer> + Send + 'a>>;
}
