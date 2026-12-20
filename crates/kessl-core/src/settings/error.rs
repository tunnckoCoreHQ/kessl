use std::path::PathBuf;

/// Why a program gets no settings.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A place gave a value that the setting cannot take.
    #[error("{place} gives {text:?} for `{name}`: {reason}")]
    Value {
        place: String,
        name: &'static str,
        text: String,
        reason: String,
    },

    /// A file or a folder that the settings read is not what it must be.
    #[error("{}: {reason}", path.display())]
    Path { path: PathBuf, reason: String },

    /// A variable that the settings read holds bytes that are no text.
    #[error("the variable {variable} is no UTF-8 text")]
    NotText { variable: String },

    /// No flag, no variable, and no config file gives a setting that has no default. The client
    /// token then comes from the pairing of the client.
    #[error(
        "no flag, no variable, and no config file gives `{name}`, so the pairing gives the client token"
    )]
    NoValue { name: &'static str },

    /// The machine names no home folder, so a default folder has no place.
    #[error("HOME is not set")]
    NoHome,

    /// The machine names no runtime folder, so the socket of the vault has no place.
    #[error("XDG_RUNTIME_DIR is not set, so the socket of the vault has no folder")]
    NoRuntimeDir,

    /// The setting `listen` has no value, which is no error for the server.
    #[error("no TCP address: the server listens only on the socket of the vault")]
    OnlySocket,
}
