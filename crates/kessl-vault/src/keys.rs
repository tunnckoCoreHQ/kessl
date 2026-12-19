use age::secrecy::{ExposeSecret, SecretString};

use crate::Error;

/// The first bytes of every `age` file.
const AGE_FILE_START: &[u8] = b"age-encryption.org/";

/// A key pair of `age::pq`. The server key and the recovery key are key pairs.
pub struct KeyPair(pub(crate) age::pq::Identity);

impl KeyPair {
    pub fn generate() -> Self {
        Self(age::pq::Identity::generate())
    }

    /// Reads the text that [`KeyPair::to_text`] gives.
    pub fn from_text(text: &str) -> Result<Self, Error> {
        let identity = text.parse().map_err(|_| Error::InvalidKey)?;

        Ok(Self(identity))
    }

    /// The secret text of the key pair. It starts with `AGE-SECRET-KEY-PQ-1`.
    pub fn to_text(&self) -> String {
        self.0.to_string().expose_secret().to_owned()
    }

    /// The secret text of the key pair, encrypted with a passphrase: an `age` file for the
    /// passphrase recipient.
    pub fn to_passphrase_file(&self, passphrase: &str) -> Result<Vec<u8>, Error> {
        let recipient = age::scrypt::Recipient::new(SecretString::from(passphrase.to_owned()));

        Ok(age::encrypt(
            &recipient,
            self.0.to_string().expose_secret().as_bytes(),
        )?)
    }

    /// Reads the file that [`KeyPair::to_passphrase_file`] gives.
    pub fn from_passphrase_file(file: &[u8], passphrase: &str) -> Result<Self, Error> {
        let identity = age::scrypt::Identity::new(SecretString::from(passphrase.to_owned()));
        let text = age::decrypt(&identity, file).map_err(|error| match error {
            age::DecryptError::DecryptionFailed => Error::WrongPassphrase,
            other => Error::Decrypt(other),
        })?;
        let text = SecretString::from(String::from_utf8(text).map_err(|_| Error::InvalidKey)?);

        Self::from_text(text.expose_secret())
    }

    /// True for the bytes of a file that [`KeyPair::to_passphrase_file`] gives, and false for the
    /// text that [`KeyPair::to_text`] gives.
    pub fn is_passphrase_file(bytes: &[u8]) -> bool {
        bytes.starts_with(AGE_FILE_START)
    }
}
