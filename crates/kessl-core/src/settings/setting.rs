//! The names of the settings, and the order of the places that give a value.

use crate::settings::file::ConfigFile;
use crate::settings::value::{Source, Value};

/// A program that takes settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Program {
    Server,
    Bridge,
    Client,
}

impl Program {
    /// The three programs, in the order that `kessl settings` prints them.
    pub const ALL: [Self; 3] = [Self::Server, Self::Bridge, Self::Client];

    // @lat: [[0025-the-server-crate-is-a-library-and-kessl-server-runs-it]]
    /// The name of the program, as `kessl settings` prints it and as the pairings know it. The
    /// server and the bridge are commands of the binary `kessl`, and they keep the names of the
    /// binaries that they were.
    pub fn name(self) -> &'static str {
        match self {
            Self::Server => "kessl-server",
            Self::Bridge => "kessl-bridge",
            Self::Client => "kessl",
        }
    }
}

/// One setting. A secret is never a setting: it stays in its variable and in its own file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Setting {
    /// The vault name, which picks the default folder of the vault.
    Vault,
    /// The folder of the vault: the config file and the sealed server key.
    Dir,
    /// The storage of the vault, as a URL.
    Store,
    /// The address that the server listens on.
    Listen,
    /// The idle time after which the server locks itself, or `never`.
    LockAfter,
    /// The pinentry program that asks for the PIN of a locked server and of each new service key.
    Pinentry,
    /// The address of the server, for a client.
    Server,
    /// The file that holds the client token of the CLI, in place of its pairing.
    ClientTokenFile,
    /// The file that holds the client token of the bridge, in place of its pairing.
    BridgeTokenFile,
}

impl Setting {
    /// Every setting, in the order that `kessl settings` prints the settings of a program.
    pub const ALL: [Self; 9] = [
        Self::Vault,
        Self::Dir,
        Self::Store,
        Self::Listen,
        Self::LockAfter,
        Self::Pinentry,
        Self::Server,
        Self::ClientTokenFile,
        Self::BridgeTokenFile,
    ];

    /// The name: the flag without its `--`, and the key in the config file.
    pub fn name(self) -> &'static str {
        match self {
            Self::Vault => "vault",
            Self::Dir => "dir",
            Self::Store => "store",
            Self::Listen => "listen",
            Self::LockAfter => "lock-after",
            Self::Pinentry => "pinentry",
            Self::Server => "server",
            Self::ClientTokenFile => "client-token-file",
            Self::BridgeTokenFile => "bridge-token-file",
        }
    }

    /// The setting with this name.
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|setting| setting.name() == name)
    }

    /// The flag: `--` and the name.
    pub fn flag(self) -> String {
        format!("--{}", self.name())
    }

    /// The variable: `KESSL_` and the name in uppercase, with a `_` for each `-`.
    pub fn variable(self) -> String {
        format!("KESSL_{}", self.name().to_uppercase().replace('-', "_"))
    }

    /// The programs that take the setting.
    pub fn programs(self) -> &'static [Program] {
        match self {
            Self::Vault | Self::Dir => &[Program::Server, Program::Bridge, Program::Client],
            Self::Store | Self::Listen | Self::LockAfter | Self::Pinentry => &[Program::Server],
            Self::Server => &[Program::Bridge, Program::Client],
            Self::ClientTokenFile => &[Program::Client],
            Self::BridgeTokenFile => &[Program::Bridge],
        }
    }

    /// False for the two settings that find the config file, so the file cannot give them.
    pub fn in_file(self) -> bool {
        !matches!(self, Self::Vault | Self::Dir)
    }

    /// The value from the first place that gives one: the flag, then the variable, then the
    /// config file. `None` leaves the default to the host.
    ///
    /// A variable that is empty counts as not set.
    pub fn first_given(
        self,
        flag: Option<&str>,
        variable: impl FnOnce(&str) -> Option<String>,
        file: Option<&ConfigFile>,
    ) -> Option<Value> {
        if let Some(text) = flag {
            return Some(Value::new(self, text, Source::Flag));
        }

        let from_variable = variable(&self.variable()).filter(|text| !text.is_empty());
        if let Some(text) = from_variable {
            return Some(Value::new(self, text, Source::Variable));
        }

        let file = file?;
        let text = file.get(self)?;

        Some(Value::new(self, text, Source::File(file.path().to_owned())))
    }
}
