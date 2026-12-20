use serde::{Deserialize, Serialize};

use crate::vault::utils::base64_bytes;

// @lat: [[storage#The layout]]
/// The secret of an entry. Each variant is one kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Secret {
    Note {
        text: String,
    },
    ApiKey {
        key: String,
    },
    Password {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        password: String,
    },
    Totp {
        /// The key in base32.
        key: String,
        digits: u8,
        /// The seconds that one code lasts.
        period: u64,
        algorithm: Algorithm,
    },
    Hotp {
        /// The key in base32.
        key: String,
        digits: u8,
        /// The counter of the next code.
        counter: u64,
        algorithm: Algorithm,
    },
    Passkey {
        /// The bytes of the `soft-fido2-ctap` credential. The server reads them.
        #[serde(with = "base64_bytes")]
        credential: Vec<u8>,
    },
    Seed {
        #[serde(with = "base64_bytes")]
        seed: [u8; 32],
    },
}

/// The hash of a `totp` or `hotp` code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}
