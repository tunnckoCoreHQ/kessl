use age::secrecy::{ExposeSecret, SecretString};

use crate::vault::Error;

/// The first bytes of every `age` file.
const AGE_FILE_START: &[u8] = b"age-encryption.org/";

/// A key pair of `age::pq`. The server key, the recovery key, and each service key are key pairs.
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

    /// The recipient of the key pair: its public text, which starts with `age1pq1`. A vault
    /// gives the key pair a slot in every file with [`crate::vault::Vault::add_recipient`].
    pub fn recipient(&self) -> String {
        self.0.to_public().to_string()
    }

    /// The secret text of the key pair, encrypted with a PIN: an `age` file for the `scrypt`
    /// recipient of `age`.
    pub fn to_pin_file(&self, pin: &str) -> Result<Vec<u8>, Error> {
        let recipient = age::scrypt::Recipient::new(SecretString::from(pin.to_owned()));

        Ok(age::encrypt(
            &recipient,
            self.0.to_string().expose_secret().as_bytes(),
        )?)
    }

    /// Reads the file that [`KeyPair::to_pin_file`] gives.
    pub fn from_pin_file(file: &[u8], pin: &str) -> Result<Self, Error> {
        let identity = age::scrypt::Identity::new(SecretString::from(pin.to_owned()));
        let text = age::decrypt(&identity, file).map_err(|error| match error {
            age::DecryptError::DecryptionFailed => Error::WrongPin,
            other => Error::Decrypt(other),
        })?;
        let text = SecretString::from(String::from_utf8(text).map_err(|_| Error::InvalidKey)?);

        Self::from_text(text.expose_secret())
    }

    /// True for the bytes of a file that [`KeyPair::to_pin_file`] gives, and false for the text
    /// that [`KeyPair::to_text`] gives.
    pub fn is_pin_file(bytes: &[u8]) -> bool {
        bytes.starts_with(AGE_FILE_START)
    }
}
