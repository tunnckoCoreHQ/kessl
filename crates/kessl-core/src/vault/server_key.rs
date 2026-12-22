//! The server key as its host keeps it: sealed by the key protection of the host, and encrypted
//! with the PIN first when the vault has one.

// @lat: [[server#The host gives the machine#The key protection]]

use std::io;

use age::secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::vault::{Error, KeyPair};

/// The characters that a PIN has at least.
pub(crate) const MIN_PIN_LENGTH: usize = 4;

/// The largest work factor of `scrypt` that an open takes, as the power of two. Such a file needs
/// 4 GiB of memory, and a seal on a fast machine stays well below it.
// @lat: [[server#The host gives the machine#The key protection]]
const MAX_WORK_FACTOR: u8 = 22;

/// The first bytes of every `age` file.
const AGE_FILE_START: &[u8] = b"age-encryption.org/";

/// The key protection of a host.
///
/// The server keeps only the sealed bytes while it is locked. A host gives its own protection,
/// such as `systemd-creds` on a Linux machine.
pub trait KeyProtection: Send + Sync {
    fn seal(&self, server_key: &[u8]) -> io::Result<Vec<u8>>;

    fn unseal(&self, sealed: &[u8]) -> io::Result<Vec<u8>>;
}

/// Refuses a PIN under 4 characters. A host checks a new PIN with it before it makes a file.
pub fn check_pin(pin: &str) -> Result<(), Error> {
    if pin.chars().count() < MIN_PIN_LENGTH {
        return Err(Error::ShortPin);
    }

    Ok(())
}

/// Seals a server key for its host, and refuses a PIN that [`check_pin`] refuses.
///
/// With a PIN, the PIN encrypts the text of the server key first, and the key protection seals
/// that file. Then an open needs the key protection and the PIN. With no PIN, the key protection
/// alone opens it.
pub fn seal_server_key(
    protection: &dyn KeyProtection,
    server_key: &KeyPair,
    pin: Option<&str>,
) -> Result<Vec<u8>, Error> {
    let text = Zeroizing::new(server_key.to_text());
    let unsealed = match pin {
        Some(pin) => {
            check_pin(pin)?;
            let recipient = age::scrypt::Recipient::new(SecretString::from(pin.to_owned()));
            Zeroizing::new(age::encrypt(&recipient, text.as_bytes())?)
        }
        None => Zeroizing::new(text.as_bytes().to_vec()),
    };

    protection.seal(&unsealed).map_err(Error::Protection)
}

/// Opens a sealed server key: it unseals it and opens it with the PIN, as
/// [`UnsealedServerKey::open`] does.
pub fn open_server_key(
    protection: &dyn KeyProtection,
    sealed: &[u8],
    pin: Option<&str>,
) -> Result<KeyPair, Error> {
    UnsealedServerKey::unseal(protection, sealed)?.open(pin)
}

/// A sealed server key that the key protection unsealed: the text of the server key, or a file
/// that the PIN opens. A host unseals once and then tries each PIN that its user gives.
pub struct UnsealedServerKey(Zeroizing<Vec<u8>>);

impl UnsealedServerKey {
    pub fn unseal(protection: &dyn KeyProtection, sealed: &[u8]) -> Result<Self, Error> {
        let unsealed = protection.unseal(sealed).map_err(Error::Protection)?;

        Ok(Self(Zeroizing::new(unsealed)))
    }

    /// Whether the server key has a PIN, so that an open needs it.
    pub fn has_pin(&self) -> bool {
        self.0.starts_with(AGE_FILE_START)
    }

    /// The server key. A server key with a PIN needs it here. A server key with no PIN needs
    /// none, and it ignores one.
    pub fn open(&self, pin: Option<&str>) -> Result<KeyPair, Error> {
        if self.has_pin() {
            let pin = pin.ok_or(Error::PinNeeded)?;

            return KeyPair::from_pin_file(&self.0, pin).map_err(|error| match error {
                Error::WrongPin => Error::WrongPin,
                _ => Error::InvalidServerKey,
            });
        }

        let text = std::str::from_utf8(&self.0).map_err(|_| Error::InvalidServerKey)?;

        KeyPair::from_text(text).map_err(|_| Error::InvalidServerKey)
    }
}

impl KeyPair {
    /// Reads a server key that a PIN encrypted: the file that [`seal_server_key`] gives the key
    /// protection, an `age` file for the `scrypt` recipient of `age`.
    pub fn from_pin_file(file: &[u8], pin: &str) -> Result<Self, Error> {
        let mut identity = age::scrypt::Identity::new(SecretString::from(pin.to_owned()));
        identity.set_max_work_factor(MAX_WORK_FACTOR);
        let text = age::decrypt(&identity, file).map_err(|error| match error {
            age::DecryptError::DecryptionFailed => Error::WrongPin,
            other => Error::Decrypt(other),
        })?;
        let text = SecretString::from(String::from_utf8(text).map_err(|_| Error::InvalidKey)?);

        Self::from_text(text.expose_secret())
    }
}
