use age::secrecy::ExposeSecret;

use crate::Error;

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
}
