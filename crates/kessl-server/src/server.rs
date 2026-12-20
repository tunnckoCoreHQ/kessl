//! The state of the server: the storage, the key protection, the clock, the locked and unlocked
//! state, and the idle lock.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use kessl_vault::{KeyPair, Storage, Vault};
use subtle::ConstantTimeEq;
use tokio::sync::{MappedMutexGuard, Mutex, MutexGuard};
use zeroize::Zeroizing;

use crate::passkey::SecurityKey;
use crate::{Clock, KeyProtection};

/// The characters that a PIN has at least.
const MIN_PIN_LENGTH: usize = 4;

/// What can go wrong when a server makes or opens its vault.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the key protection failed: {0}")]
    Protection(#[from] io::Error),

    #[error("the machine gave no random bytes: {0}")]
    Random(#[from] getrandom::Error),

    #[error("the unsealed bytes are no server key")]
    ServerKey,

    #[error("a PIN has {min} characters or more", min = MIN_PIN_LENGTH)]
    ShortPin,

    #[error("the vault has a PIN, and the unlock gave none")]
    PinNeeded,

    #[error("the PIN is wrong")]
    WrongPin,

    #[error(transparent)]
    Vault(#[from] kessl_vault::Error),
}

/// What `init` makes for the host of the server and for the owner.
pub struct Init {
    pub sealed_server_key: Vec<u8>,
    pub tokens: Tokens,
    pub recovery_key: String,
}

/// What `join` makes for the host of a second server, and for the server that holds the vault.
pub struct Joined {
    pub sealed_server_key: Vec<u8>,
    pub tokens: Tokens,
    /// The recipient of the new server key. `Vault::add_recipient` gives it its slots.
    pub recipient: String,
}

/// The two tokens of a server. Each one has a name, so a host cannot give one for the other.
#[derive(Clone)]
pub struct Tokens {
    /// The client token. It is good for every request.
    pub client: String,
    /// The bridge token. It is good only for the requests of the bridge, which the HTTP API names.
    pub bridge: String,
}

/// Which of the two tokens a request sent.
pub(crate) enum Token {
    Client,
    Bridge,
}

/// The server is locked: it holds no server key in memory.
pub(crate) struct Locked;

/// What an unlocked server holds in memory. A lock drops all of it.
pub(crate) struct Unlocked {
    pub(crate) vault: Vault,
    pub(crate) security_key: SecurityKey,
    /// A vault with no PIN has no idle lock, because its server would unlock again by
    /// itself.
    has_pin: bool,
}

/// A server: it holds the vault and answers requests while it is unlocked.
#[derive(Clone)]
pub struct Server {
    inner: Arc<Inner>,
}

struct Inner {
    storage: Storage,
    protection: Arc<dyn KeyProtection>,
    clock: Arc<dyn Clock>,
    sealed_server_key: Vec<u8>,
    tokens: Tokens,
    idle_time: Option<Duration>,
    /// The time of the last use of an entry, or of the unlock when no request used one since: the
    /// nanoseconds since the Unix epoch.
    last_use: AtomicU64,
    unlocked: Mutex<Option<Unlocked>>,
}

/// Refuses a PIN under 4 characters. A host checks a new PIN with it before it makes a vault.
pub fn check_pin(pin: &str) -> Result<(), Error> {
    if pin.chars().count() < MIN_PIN_LENGTH {
        return Err(Error::ShortPin);
    }

    Ok(())
}

/// Makes a vault in the storage: the server key, the recovery key, the client token, and the
/// bridge token.
///
/// The host decides if the vault has a PIN, and the PIN seals the server key as
/// [`seal_server_key`] says. A PIN is any text of 4 characters or more.
///
/// The server key is sealed before the vault is made, so a protection that fails leaves no vault
/// that no server can open.
pub async fn init(
    storage: Storage,
    protection: &dyn KeyProtection,
    pin: Option<&str>,
) -> Result<Init, Error> {
    if let Some(pin) = pin {
        check_pin(pin)?;
    }

    let server_key = KeyPair::generate();
    let recovery_key = KeyPair::generate();
    let tokens = Tokens {
        client: new_token()?,
        bridge: new_token()?,
    };

    let sealed_server_key = seal_server_key(protection, &server_key, pin)?;
    let _: Vault = Vault::create(storage, &server_key, &recovery_key).await?;

    Ok(Init {
        sealed_server_key,
        tokens,
        recovery_key: recovery_key.to_text(),
    })
}

/// Makes what a second server needs for a vault that another server holds: its own server key,
/// its client token, and its bridge token. It makes no vault and reads no storage.
///
/// The new server key opens no file yet. A server that holds the vault gives the recipient its
/// slots with `Vault::add_recipient`. The PIN is as for [`init`].
pub fn join(protection: &dyn KeyProtection, pin: Option<&str>) -> Result<Joined, Error> {
    if let Some(pin) = pin {
        check_pin(pin)?;
    }

    let server_key = KeyPair::generate();
    let tokens = Tokens {
        client: new_token()?,
        bridge: new_token()?,
    };

    let sealed_server_key = seal_server_key(protection, &server_key, pin)?;

    Ok(Joined {
        sealed_server_key,
        tokens,
        recipient: server_key.recipient(),
    })
}

/// Seals a server key for the host of the server.
///
/// With a PIN, the text of the server key is encrypted with the PIN first, and the key
/// protection seals that file. Then an unlock needs the key protection and the PIN. With no
/// PIN, the key protection alone unlocks.
pub fn seal_server_key(
    protection: &dyn KeyProtection,
    server_key: &KeyPair,
    pin: Option<&str>,
) -> Result<Vec<u8>, Error> {
    let sealed = match pin {
        Some(pin) => protection.seal(&server_key.to_pin_file(pin)?)?,
        None => protection.seal(Zeroizing::new(server_key.to_text()).as_bytes())?,
    };

    Ok(sealed)
}

/// Opens a sealed server key: the key protection unseals it, and then it is the text of the
/// server key, or a file that the PIN opens.
///
/// A server key with a PIN needs it here. A server key with no PIN takes none.
pub fn open_server_key(
    protection: &dyn KeyProtection,
    sealed_server_key: &[u8],
    pin: Option<&str>,
) -> Result<KeyPair, Error> {
    let unsealed = Zeroizing::new(protection.unseal(sealed_server_key)?);

    server_key_in(&unsealed, pin)
}

impl Server {
    /// A locked server on a storage, with the sealed server key and the tokens that `init` or `join` left
    /// for it.
    ///
    /// With an idle time, the server locks itself after that long with no use of an entry.
    pub fn new(
        storage: Storage,
        protection: Arc<dyn KeyProtection>,
        clock: Arc<dyn Clock>,
        sealed_server_key: Vec<u8>,
        tokens: Tokens,
        idle_time: Option<Duration>,
    ) -> Self {
        let inner = Inner {
            storage,
            protection,
            clock,
            sealed_server_key,
            tokens,
            idle_time,
            last_use: AtomicU64::new(0),
            unlocked: Mutex::new(None),
        };

        Self {
            inner: Arc::new(inner),
        }
    }

    /// The router of the HTTP API.
    pub fn router(&self) -> Router {
        crate::api::router(self.clone())
    }

    /// Unseals the server key and opens the vault with it. An unlocked server stays as it is.
    ///
    /// A vault with a PIN needs it here. A vault with no PIN takes none.
    pub async fn unlock(&self, pin: Option<&str>) -> Result<(), Error> {
        let mut unlocked = self.inner.unlocked.lock().await;
        if unlocked.is_some() {
            return Ok(());
        }

        let unsealed = Zeroizing::new(
            self.inner
                .protection
                .unseal(&self.inner.sealed_server_key)?,
        );
        let server_key = server_key_in(&unsealed, pin)?;
        *unlocked = Some(Unlocked {
            vault: Vault::open(self.inner.storage.clone(), &server_key).await?,
            security_key: SecurityKey::new(),
            has_pin: KeyPair::is_pin_file(&unsealed),
        });
        self.start_idle_time();

        Ok(())
    }

    /// Drops the server key from memory.
    pub async fn lock(&self) {
        *self.inner.unlocked.lock().await = None;
    }

    /// Locks the server when its idle time is over, and says if it did.
    ///
    /// The library starts no timer. The router calls this before it answers each request. A host
    /// that can run a timer calls it too, so the server key leaves the memory on time there.
    pub async fn lock_if_idle(&self) -> bool {
        let mut unlocked = self.inner.unlocked.lock().await;
        let is_idle = unlocked
            .as_ref()
            .and_then(|unlocked| self.locks_at(unlocked))
            .is_some_and(|locks_at| locks_at <= self.inner.clock.now());
        if is_idle {
            *unlocked = None;
        }

        is_idle
    }

    pub async fn is_locked(&self) -> bool {
        self.inner.unlocked.lock().await.is_none()
    }

    /// The time of the clock of the host, in seconds since the Unix epoch.
    pub(crate) fn now(&self) -> u64 {
        self.inner.clock.now().as_secs()
    }

    /// Starts the idle time again. An unlock calls this, and so does each handler after a use of
    /// an entry.
    pub(crate) fn start_idle_time(&self) {
        let now = u64::try_from(self.inner.clock.now().as_nanos()).unwrap_or(u64::MAX);

        self.inner.last_use.store(now, Ordering::Relaxed);
    }

    /// The time at which an unlocked server locks itself: its idle time after the last use, as
    /// the time since the Unix epoch. It gives `None` for a server with no idle lock.
    pub(crate) fn locks_at(&self, unlocked: &Unlocked) -> Option<Duration> {
        let idle_time = self.inner.idle_time.filter(|_| unlocked.has_pin)?;
        let last_use = Duration::from_nanos(self.inner.last_use.load(Ordering::Relaxed));

        Some(last_use.saturating_add(idle_time))
    }

    /// Which of the two tokens a request sent, when it sent one of them.
    pub(crate) fn which_token(&self, sent: &str) -> Option<Token> {
        let sent_is = |token: &str| bool::from(sent.as_bytes().ct_eq(token.as_bytes()));

        if sent_is(&self.inner.tokens.client) {
            return Some(Token::Client);
        }
        if sent_is(&self.inner.tokens.bridge) {
            return Some(Token::Bridge);
        }

        None
    }

    /// The opened vault, for one request at a time.
    pub(crate) async fn vault(&self) -> Result<MappedMutexGuard<'_, Vault>, Locked> {
        let unlocked = self.unlocked().await?;

        Ok(MappedMutexGuard::map(unlocked, |unlocked| {
            &mut unlocked.vault
        }))
    }

    /// What the unlocked server holds, for one request at a time.
    pub(crate) async fn unlocked(&self) -> Result<MappedMutexGuard<'_, Unlocked>, Locked> {
        MutexGuard::try_map(self.inner.unlocked.lock().await, Option::as_mut).map_err(|_| Locked)
    }
}

/// The server key in the unsealed bytes: its text, or its text in a file that the PIN opens.
fn server_key_in(unsealed: &[u8], pin: Option<&str>) -> Result<KeyPair, Error> {
    if !KeyPair::is_pin_file(unsealed) {
        let text = std::str::from_utf8(unsealed).map_err(|_| Error::ServerKey)?;

        return KeyPair::from_text(text).map_err(|_| Error::ServerKey);
    }

    let pin = pin.ok_or(Error::PinNeeded)?;

    KeyPair::from_pin_file(unsealed, pin).map_err(|error| match error {
        kessl_vault::Error::WrongPin => Error::WrongPin,
        _ => Error::ServerKey,
    })
}

/// A new token: the lowercase hex of 32 random bytes.
fn new_token() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)?;

    Ok(hex::encode(bytes))
}
