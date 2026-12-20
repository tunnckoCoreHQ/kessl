use std::io;

use crate::vault::server_key::MIN_PIN_LENGTH;

/// What can go wrong in the vault.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the storage holds no vault")]
    NoVault,
    #[error("the storage already holds a vault")]
    VaultExists,
    #[error("the vault has no slot for this key")]
    NoSlot,
    #[error("the other storage holds another vault")]
    OtherVault,
    #[error(
        "the two storages list other recipients: only this one lists {only_ours:?}, and only the other one lists {only_theirs:?}"
    )]
    OtherRecipients {
        only_ours: Vec<String>,
        only_theirs: Vec<String>,
    },
    #[error("the text is not a recipient")]
    InvalidRecipient,
    #[error("the vault holds no such entry")]
    NotFound,
    #[error("the vault already holds an entry with this id")]
    Exists,
    #[error("another writer changed the entry: read it again")]
    Changed,
    #[error("the id of an entry is lowercase hex")]
    InvalidId,
    #[error("the entry has another kind")]
    WrongKind,
    #[error("the secret cannot be used: {0}")]
    InvalidSecret(&'static str),
    #[error("a derived key has 8160 bytes at most")]
    InvalidLength,
    #[error("the recipe cannot be made: {0}")]
    InvalidRecipe(&'static str),
    #[error("the storage holds no such service key")]
    NoServiceKey,
    #[error("a service key already has this name")]
    NameTaken,
    #[error("the text is not a key pair")]
    InvalidKey,
    #[error("the PIN is wrong")]
    WrongPin,
    #[error("a PIN has {min} characters or more", min = MIN_PIN_LENGTH)]
    ShortPin,
    #[error("the vault has a PIN, and the unlock gave none")]
    PinNeeded,
    #[error("the key protection failed: {0}")]
    Protection(io::Error),
    #[error("the unsealed bytes are no server key")]
    InvalidServerKey,
    #[error("the key is not the recovery key of the vault")]
    WrongRecoveryKey,
    #[error("the vault has more than one server key, so name the recipient of the one to replace: {}", .0.join(", "))]
    WhichServerKey(Vec<String>),
    #[error("a file of the vault is not valid: {0}")]
    InvalidFile(String),
    #[error("the URL of the storage is not valid: {0}")]
    InvalidUrl(#[from] url::ParseError),
    #[error(transparent)]
    Storage(#[from] object_store::Error),
    #[error(transparent)]
    Encrypt(#[from] age::EncryptError),
    #[error(transparent)]
    Decrypt(#[from] age::DecryptError),
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::InvalidFile(error.to_string())
    }
}
