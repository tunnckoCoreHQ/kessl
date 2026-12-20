use age::secrecy::ExposeSecret;

use crate::vault::Error;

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
}
