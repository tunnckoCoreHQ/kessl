//! Why a command fails, and the exit code of each kind of failure.

use serde_json::{Value, json};

pub const FAILED: u8 = 1;
pub const USAGE: u8 = 2;
pub const NOT_FOUND: u8 = 3;
pub const MORE_THAN_ONE: u8 = 4;
pub const NO_PIN: u8 = 5;
pub const WRONG_TOKEN: u8 = 6;
pub const NOT_REACHABLE: u8 = 7;

/// One failure of a command: the exit code, a stable code for `--json`, and a text for a person.
#[derive(Debug)]
pub struct Failure {
    pub exit: u8,
    pub code: String,
    pub message: String,
    /// The ids of the entries when more than one entry has the name.
    pub ids: Vec<String>,
}

impl Failure {
    pub fn new(exit: u8, code: &str, message: impl Into<String>) -> Self {
        Self {
            exit,
            code: code.to_owned(),
            message: message.into(),
            ids: Vec::new(),
        }
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(USAGE, "usage", message)
    }

    pub fn to_json(&self) -> Value {
        let mut error = json!({"error": self.code, "message": self.message});
        if !self.ids.is_empty() {
            error["ids"] = json!(self.ids);
        }

        error
    }
}

/// A setting that the client cannot take is a usage failure.
impl From<kessl_core::settings::Error> for Failure {
    fn from(error: kessl_core::settings::Error) -> Self {
        Self::usage(error.to_string())
    }
}

/// The exit code for an error answer of the server, by its HTTP status and its code. A locked
/// server that no prompt unlocked and a new service key that the user did not confirm have one
/// exit code: no PIN came.
pub fn exit_of(status: u16, code: &str) -> u8 {
    match (status, code) {
        (401, _) => WRONG_TOKEN,
        (404, _) => NOT_FOUND,
        (423, _) | (_, "not_confirmed") => NO_PIN,
        _ => FAILED,
    }
}

impl From<kessl_core::client::Error> for Failure {
    fn from(error: kessl_core::client::Error) -> Self {
        use kessl_core::client::Error;

        let message = error.to_string();
        match error {
            Error::Url => Self::usage(message),
            // Without a runtime folder, the default socket has no place, and no server answers.
            Error::NoAddress(_) | Error::NotReachable { .. } => {
                Self::new(NOT_REACHABLE, "not_reachable", message)
            }
            Error::Refused { status, code, .. } => {
                Self::new(exit_of(status, &code), &code, message)
            }
            Error::Answer { .. } => Self::new(FAILED, "failed", message),
            Error::NoHome
            | Error::File { .. }
            | Error::TokenFile { .. }
            | Error::NotPaired { .. } => Self::new(WRONG_TOKEN, "no_token", message),
        }
    }
}
