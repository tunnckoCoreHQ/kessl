//! The state of the server: the storage, the key protection, the clock, the prompt, the locked
//! and unlocked state, and the idle lock.

use std::io;
use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use kessl_vault::{Access, KeyPair, Storage, Vault};
use subtle::ConstantTimeEq;
use tokio::sync::{MappedMutexGuard, Mutex, MutexGuard};
use zeroize::Zeroizing;

use crate::passkey::SecurityKey;
use crate::{Answer, Clock, KeyProtection, Prompt};

/// The characters that a PIN has at least.
const MIN_PIN_LENGTH: usize = 4;

/// The PINs that the owner can try in the prompts of one request. After the last wrong one, the
/// server gives up as for a prompt that the owner canceled.
const PIN_TRIES: u32 = 3;

/// The seconds that the server waits before it asks the owner again, after prompts that unlocked
/// nothing.
const ASK_AGAIN_AFTER: u64 = 30;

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

/// What `replace_server_key` makes for the host of the server.
pub struct Replaced {
    pub sealed_server_key: Vec<u8>,
    pub tokens: Tokens,
}

/// The two tokens of a server. Each one has a name, so a host cannot give one for the other.
#[derive(Clone)]
pub struct Tokens {
    /// The client token. It is good for every request.
    pub client: String,
    /// The bridge token. It is good only for the requests of the bridge, which the HTTP API names.
    pub bridge: String,
}

/// What a request sent to say who asks: one of the two tokens, or a service key.
#[derive(Clone)]
pub(crate) enum Bearer {
    ClientToken,
    BridgeToken,
    /// A service key, with what it gives and the vault that it opened for this one request.
    ServiceKey {
        access: Access,
        vault: Arc<Vault>,
    },
}

/// The way that a request came to the server. Only the host knows it, from the listener that took
/// the request, so the host gives it to [`Server::router`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// Over the socket of the vault. Only a process of the user of the server can open it.
    Socket,
    /// Over the network, such as a TCP address. Everyone who reaches the address can send it.
    Network,
}

/// The server is locked: it holds no server key in memory.
pub(crate) struct Locked;

/// The vault of one request. It holds the mutex of the unlocked state, so the server answers
/// one request at a time.
pub(crate) enum OpenVault<'a> {
    OfServer(MappedMutexGuard<'a, Vault>),
    OfServiceKey {
        vault: &'a Vault,
        _turn: MutexGuard<'a, Option<Unlocked>>,
    },
}

impl Deref for OpenVault<'_> {
    type Target = Vault;

    fn deref(&self) -> &Vault {
        match self {
            Self::OfServer(vault) => vault,
            Self::OfServiceKey { vault, .. } => vault,
        }
    }
}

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
    prompt: Option<Arc<dyn Prompt>>,
    sealed_server_key: Vec<u8>,
    tokens: Tokens,
    idle_time: Option<Duration>,
    /// The time of the last use of an entry, or of the unlock when no request used one since: the
    /// nanoseconds since the Unix epoch.
    last_use: AtomicU64,
    unlocked: Mutex<Option<Unlocked>>,
    /// The time of the last prompts that unlocked nothing. A request holds this mutex while its
    /// prompt shows, so one prompt shows at a time, and every other request waits here for its
    /// answer.
    last_refusal: Mutex<Option<u64>>,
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

/// The key that opens the vault when a server gets a new server key. It is the only difference
/// between a rotation and a recovery.
pub enum Opener {
    /// The server key of this server. The new server key takes its slot.
    ServerKey(KeyPair),
    /// The recovery key, and the recipient of the server key whose slot the new server key takes.
    /// With no recipient, the vault must have one server key.
    RecoveryKey {
        key: KeyPair,
        replaces: Option<String>,
    },
}

/// Gives this server a new server key and two new tokens.
///
/// Every file of the vault is written again with the new server key in the slot of the old one,
/// so the old server key opens nothing. The slots of the recovery key and of the other servers
/// stay. The host decides if the new server key has a PIN, as for [`init`].
///
/// The new server key is sealed before a file changes, so a short PIN or a protection that fails
/// leaves the vault as it was. A run that stops later leaves a vault that the recovery key still
/// opens, and a second run with the recovery key finishes the work.
pub async fn replace_server_key(
    storage: Storage,
    protection: &dyn KeyProtection,
    opener: Opener,
    server_key: &KeyPair,
    pin: Option<&str>,
) -> Result<Replaced, Error> {
    if let Some(pin) = pin {
        check_pin(pin)?;
    }

    let tokens = Tokens {
        client: new_token()?,
        bridge: new_token()?,
    };
    let (opener, old) = match &opener {
        Opener::ServerKey(key) => (key, Some(key.recipient())),
        Opener::RecoveryKey { key, replaces } => (key, replaces.clone()),
    };

    let sealed_server_key = seal_server_key(protection, server_key, pin)?;
    kessl_vault::replace_server_key(&storage, opener, old.as_deref(), server_key).await?;

    Ok(Replaced {
        sealed_server_key,
        tokens,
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
    /// With a prompt, a locked server asks its owner for the PIN when a request needs an entry.
    /// With none, it refuses the request. With an idle time, the server locks itself after that
    /// long with no use of an entry.
    pub fn new(
        storage: Storage,
        protection: Arc<dyn KeyProtection>,
        clock: Arc<dyn Clock>,
        prompt: Option<Arc<dyn Prompt>>,
        sealed_server_key: Vec<u8>,
        tokens: Tokens,
        idle_time: Option<Duration>,
    ) -> Self {
        let inner = Inner {
            storage,
            protection,
            clock,
            prompt,
            sealed_server_key,
            tokens,
            idle_time,
            last_use: AtomicU64::new(0),
            unlocked: Mutex::new(None),
            last_refusal: Mutex::new(None),
        };

        Self {
            inner: Arc::new(inner),
        }
    }

    /// The router of the HTTP API for one listener of the host. Every request of that listener
    /// comes the same way, and each handler can read that way as `Extension<Via>`.
    pub fn router(&self, via: Via) -> Router {
        crate::api::router(self.clone(), via)
    }

    /// Unseals the server key and opens the vault with it. An unlocked server stays as it is.
    ///
    /// A vault with a PIN needs it here. A vault with no PIN takes none.
    pub async fn unlock(&self, pin: Option<&str>) -> Result<(), Error> {
        let mut unlocked = self.inner.unlocked.lock().await;
        if unlocked.is_some() {
            return Ok(());
        }

        let unsealed = self.unsealed()?;
        let server_key = server_key_in(&unsealed, pin)?;
        let has_pin = KeyPair::is_pin_file(&unsealed);
        *unlocked = Some(self.open(&server_key, has_pin).await?);
        self.start_idle_time();

        Ok(())
    }

    /// Asks the owner for the PIN and unlocks the server with it, for a request that needs an
    /// entry while the server is locked.
    ///
    /// The server stays locked when its host gives no prompt, and when the prompts unlock
    /// nothing. Then it asks again only after 30 seconds.
    async fn ask_owner(&self) {
        let Some(prompt) = &self.inner.prompt else {
            return;
        };

        // The prompt that this request waited for can have unlocked the server.
        let mut last_refusal = self.inner.last_refusal.lock().await;
        if !self.is_locked().await {
            return;
        }
        if last_refusal.is_some_and(|refused| self.now().abs_diff(refused) < ASK_AGAIN_AFTER) {
            return;
        }

        if !self.unlock_with(prompt.as_ref()).await {
            *last_refusal = Some(self.now());
        }
    }

    /// Shows the prompt until a PIN opens the vault, and says if one did. It gives up when the
    /// prompt gives no PIN, after the third wrong PIN, and when the unlock fails for another
    /// reason.
    async fn unlock_with(&self, prompt: &dyn Prompt) -> bool {
        let Ok(unsealed) = self.unsealed() else {
            return false;
        };
        // A vault with no PIN has nothing to ask for.
        if !KeyPair::is_pin_file(&unsealed) {
            return false;
        }

        for tries in 0..PIN_TRIES {
            let Answer::Pin(pin) = prompt.ask(tries > 0).await else {
                return false;
            };

            let server_key = match server_key_in(&unsealed, Some(&pin)) {
                Ok(server_key) => server_key,
                Err(Error::WrongPin) => continue,
                Err(_) => return false,
            };
            let Ok(opened) = self.open(&server_key, true).await else {
                return false;
            };
            let mut unlocked = self.inner.unlocked.lock().await;
            if unlocked.is_none() {
                *unlocked = Some(opened);
                self.start_idle_time();
            }

            return true;
        }

        false
    }

    /// The bytes that the key protection sealed: the server key, or its file that the PIN opens.
    fn unsealed(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let unsealed = self
            .inner
            .protection
            .unseal(&self.inner.sealed_server_key)?;

        Ok(Zeroizing::new(unsealed))
    }

    /// What an unlocked server holds, made new with the server key.
    async fn open(&self, server_key: &KeyPair, has_pin: bool) -> Result<Unlocked, Error> {
        Ok(Unlocked {
            vault: Vault::open(self.inner.storage.clone(), server_key).await?,
            security_key: SecurityKey::new(),
            has_pin,
        })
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

    /// Counts a use of an entry by a request. A request with a service key is no use by the
    /// owner, so it does not start the idle time again.
    pub(crate) fn used_by(&self, bearer: &Bearer) {
        if !matches!(bearer, Bearer::ServiceKey { .. }) {
            self.start_idle_time();
        }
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

    /// What a request sent, when it is one of the two tokens or a service key of the vault.
    ///
    /// A service key opens the vault here, with the server key in its own file, for this one
    /// request. The server stays as it is, locked or unlocked.
    pub(crate) async fn bearer(&self, sent: &str) -> Result<Option<Bearer>, kessl_vault::Error> {
        let sent_is = |token: &str| bool::from(sent.as_bytes().ct_eq(token.as_bytes()));
        if sent_is(&self.inner.tokens.client) {
            return Ok(Some(Bearer::ClientToken));
        }
        if sent_is(&self.inner.tokens.bridge) {
            return Ok(Some(Bearer::BridgeToken));
        }

        let Ok(service_key) = KeyPair::from_text(sent) else {
            return Ok(None);
        };
        let storage = self.inner.storage.clone();
        match Vault::open_with_service_key(storage, &service_key).await {
            Ok((vault, key)) => Ok(Some(Bearer::ServiceKey {
                access: key.access,
                vault: Arc::new(vault),
            })),
            Err(kessl_vault::Error::NoServiceKey) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The vault for a request for an entry, for one request at a time: the vault that the
    /// service key of the request opened, else the vault of the unlocked server.
    pub(crate) async fn vault_for<'a>(
        &'a self,
        bearer: &'a Bearer,
    ) -> Result<OpenVault<'a>, Locked> {
        let Bearer::ServiceKey { vault, .. } = bearer else {
            return Ok(OpenVault::OfServer(self.vault().await?));
        };

        Ok(OpenVault::OfServiceKey {
            vault,
            _turn: self.inner.unlocked.lock().await,
        })
    }

    /// The vault of the unlocked server, for one request at a time. A locked server asks its owner
    /// for the PIN first.
    pub(crate) async fn vault(&self) -> Result<MappedMutexGuard<'_, Vault>, Locked> {
        let unlocked = self.unlocked_or_ask().await?;

        Ok(MappedMutexGuard::map(unlocked, |unlocked| {
            &mut unlocked.vault
        }))
    }

    /// What the unlocked server holds, for one request at a time that needs an entry. A locked
    /// server asks its owner for the PIN first.
    pub(crate) async fn unlocked_or_ask(&self) -> Result<MappedMutexGuard<'_, Unlocked>, Locked> {
        if let Ok(unlocked) = self.unlocked().await {
            return Ok(unlocked);
        }

        self.ask_owner().await;

        self.unlocked().await
    }

    /// What the unlocked server holds now, for one request at a time. It asks nobody.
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
