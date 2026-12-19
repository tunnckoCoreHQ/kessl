//! The state of the server: the storage, the key protection, and the locked and unlocked state.

use std::io;
use std::sync::Arc;

use axum::Router;
use kessl_vault::{KeyPair, Storage, Vault};
use subtle::ConstantTimeEq;
use tokio::sync::{MappedMutexGuard, Mutex, MutexGuard};
use zeroize::Zeroizing;

use crate::KeyProtection;
use crate::passkey::SecurityKey;

/// What can go wrong when a server makes or opens its vault.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the key protection failed: {0}")]
    Protection(#[from] io::Error),

    #[error("the machine gave no random bytes: {0}")]
    Random(#[from] getrandom::Error),

    #[error("the unsealed bytes are no server key")]
    ServerKey,

    #[error("the vault has a passphrase, and the unlock gave none")]
    PassphraseNeeded,

    #[error("the passphrase is wrong")]
    WrongPassphrase,

    #[error(transparent)]
    Vault(#[from] kessl_vault::Error),
}

/// What `init` makes for the folder of the server and for the owner.
pub struct Init {
    pub sealed_server_key: Vec<u8>,
    pub client_token: String,
    pub recovery_key: String,
}

/// The server is locked: it holds no server key in memory.
pub(crate) struct Locked;

/// What an unlocked server holds in memory. A lock drops all of it.
pub(crate) struct Unlocked {
    pub(crate) vault: Vault,
    pub(crate) security_key: SecurityKey,
}

/// A server: it holds the vault and answers requests while it is unlocked.
#[derive(Clone)]
pub struct Server {
    inner: Arc<Inner>,
}

struct Inner {
    storage: Storage,
    protection: Arc<dyn KeyProtection>,
    sealed_server_key: Vec<u8>,
    client_token: String,
    unlocked: Mutex<Option<Unlocked>>,
}

/// Makes a vault in the storage: the server key, the recovery key, and the client token.
///
/// With a passphrase, the text of the server key is encrypted with the passphrase first, and the
/// key protection seals that file. Then an unlock needs the machine and the passphrase. With no
/// passphrase, the machine alone unlocks.
///
/// The server key is sealed before the vault is made, so a protection that fails leaves no vault
/// that no server can open.
pub async fn init(
    storage: Storage,
    protection: &dyn KeyProtection,
    passphrase: Option<&str>,
) -> Result<Init, Error> {
    let server_key = KeyPair::generate();
    let recovery_key = KeyPair::generate();
    let mut client_token = [0u8; 32];
    getrandom::fill(&mut client_token)?;

    let sealed_server_key = match passphrase {
        Some(passphrase) => protection.seal(&server_key.to_passphrase_file(passphrase)?)?,
        None => protection.seal(Zeroizing::new(server_key.to_text()).as_bytes())?,
    };
    let _: Vault = Vault::create(storage, &server_key, &recovery_key).await?;

    Ok(Init {
        sealed_server_key,
        client_token: hex::encode(client_token),
        recovery_key: recovery_key.to_text(),
    })
}

impl Server {
    /// A locked server on a storage, with the two values that `init` left on the machine.
    pub fn new(
        storage: Storage,
        protection: Arc<dyn KeyProtection>,
        sealed_server_key: Vec<u8>,
        client_token: String,
    ) -> Self {
        let inner = Inner {
            storage,
            protection,
            sealed_server_key,
            client_token,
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
    /// A vault with a passphrase needs it here. A vault with no passphrase takes none.
    pub async fn unlock(&self, passphrase: Option<&str>) -> Result<(), Error> {
        let mut unlocked = self.inner.unlocked.lock().await;
        if unlocked.is_some() {
            return Ok(());
        }

        let unsealed = Zeroizing::new(
            self.inner
                .protection
                .unseal(&self.inner.sealed_server_key)?,
        );
        let server_key = server_key_in(&unsealed, passphrase)?;
        *unlocked = Some(Unlocked {
            vault: Vault::open(self.inner.storage.clone(), &server_key).await?,
            security_key: SecurityKey::new(),
        });

        Ok(())
    }

    /// Drops the server key from memory.
    pub async fn lock(&self) {
        *self.inner.unlocked.lock().await = None;
    }

    pub async fn is_locked(&self) -> bool {
        self.inner.unlocked.lock().await.is_none()
    }

    pub(crate) fn knows_client(&self, token: &str) -> bool {
        let known = self.inner.client_token.as_bytes();

        token.as_bytes().ct_eq(known).into()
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

/// The server key in the unsealed bytes: its text, or its text in a file that the passphrase opens.
fn server_key_in(unsealed: &[u8], passphrase: Option<&str>) -> Result<KeyPair, Error> {
    if !KeyPair::is_passphrase_file(unsealed) {
        let text = std::str::from_utf8(unsealed).map_err(|_| Error::ServerKey)?;

        return KeyPair::from_text(text).map_err(|_| Error::ServerKey);
    }

    let passphrase = passphrase.ok_or(Error::PassphraseNeeded)?;

    KeyPair::from_passphrase_file(unsealed, passphrase).map_err(|error| match error {
        kessl_vault::Error::WrongPassphrase => Error::WrongPassphrase,
        _ => Error::ServerKey,
    })
}
