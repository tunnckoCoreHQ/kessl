//! The settings of a program on a Linux machine: the flags of its command, the variables of its
//! process, the config file in the folder of the vault, and the defaults.

use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use url::Url;

use crate::error::Error;
use crate::file::{CONFIG_FILE, ConfigFile};
use crate::setting::{Program, Setting};
use crate::value::{Source, Value};

const DEFAULT_VAULT: &str = "default";
const DEFAULT_LISTEN: &str = "127.0.0.1:7377";
const DEFAULT_LOCK_AFTER: &str = "10m";
const DEFAULT_PINENTRY: &str = "pinentry";
const DEFAULT_SERVER: &str = "http://127.0.0.1:7377";

const VAULT_FILE: &str = ".kessl";
const SERVER_ADDRESS_FILE: &str = "server.address";
const CLIENT_TOKEN_FILE: &str = "client.token";
const BRIDGE_TOKEN_FILE: &str = "bridge.token";

/// The variables that name a home folder, which the default folders are under.
const HOME_VARIABLES: [&str; 3] = ["XDG_CONFIG_HOME", "XDG_DATA_HOME", "HOME"];

/// What a process gives besides its flags: its variables, and its current folder.
#[derive(Clone)]
pub struct Environment {
    pub variables: HashMap<String, String>,
    pub current_dir: Option<PathBuf>,
}

impl Environment {
    /// The variables and the current folder of this process.
    ///
    /// A variable of kessl or of a home folder that is no UTF-8 text is refused, so it does not
    /// count as not set in silence. Every other such variable is left out.
    pub fn of_process() -> Result<Self, Error> {
        let mut variables = HashMap::new();
        for (name, value) in std::env::vars_os() {
            let Ok(name) = name.into_string() else {
                continue;
            };
            let read_here = name.starts_with("KESSL_") || HOME_VARIABLES.contains(&name.as_str());

            match value.into_string() {
                Ok(value) => {
                    variables.insert(name, value);
                }
                Err(_) if read_here => return Err(Error::NotText { variable: name }),
                Err(_) => {}
            }
        }

        Ok(Self {
            variables,
            current_dir: std::env::current_dir().ok(),
        })
    }

    /// A variable that is set and not empty.
    fn variable(&self, name: &str) -> Option<String> {
        self.variables
            .get(name)
            .filter(|value| !value.is_empty())
            .cloned()
    }

    /// An XDG home folder: its variable, or its fallback under `HOME`.
    fn xdg_home(&self, variable: &str, fallback: &str) -> Option<PathBuf> {
        if let Some(folder) = self.variable(variable) {
            return Some(PathBuf::from(folder));
        }

        Some(PathBuf::from(self.variable("HOME")?).join(fallback))
    }
}

/// The settings of one program on a Linux machine.
pub struct Machine {
    program: Program,
    flags: Vec<(Setting, String)>,
    environment: Environment,
    vault: Value,
    /// `None` on a machine that names no home folder and gives no folder of the vault.
    dir: Option<Value>,
    file: Option<ConfigFile>,
}

impl Machine {
    /// Finds the vault name and the folder of the vault, and reads the config file when the
    /// folder holds one.
    ///
    /// `flags` holds the flags of a command, with `None` for a flag that the command did not
    /// get. A flag of a setting that the program does not take is left out.
    pub fn load(
        program: Program,
        flags: impl IntoIterator<Item = (Setting, Option<String>)>,
        environment: Environment,
    ) -> Result<Self, Error> {
        let flags: Vec<(Setting, String)> = flags
            .into_iter()
            .filter(|(setting, _)| setting.programs().contains(&program))
            .filter_map(|(setting, flag)| Some((setting, flag?)))
            .collect();
        let given = |setting: Setting| {
            let variable = |name: &str| environment.variable(name);

            setting.first_given(flag_of(&flags, setting), variable, None)
        };

        let vault = match given(Setting::Vault) {
            Some(vault) => vault,
            None => default_vault(program, &environment)?,
        };
        check_vault_name(&vault)?;

        let dir = given(Setting::Dir).or_else(|| default_dir(&environment, &vault.text));
        let file = match &dir {
            Some(dir) => read_config_file(Path::new(&dir.text))?,
            None => None,
        };

        Ok(Self {
            program,
            flags,
            environment,
            vault,
            dir,
            file,
        })
    }

    /// The vault name.
    pub fn vault(&self) -> &Value {
        &self.vault
    }

    /// The value of a setting: from its flag, then its variable, then the config file, then
    /// its default.
    pub fn get(&self, setting: Setting) -> Result<Value, Error> {
        let variable = |name: &str| self.environment.variable(name);
        let given =
            setting.first_given(flag_of(&self.flags, setting), variable, self.file.as_ref());
        let default = |text: String| Value::new(setting, text, Source::Default);

        match (setting, given) {
            (Setting::Vault, _) => Ok(self.vault.clone()),
            (Setting::Dir, _) => self.dir.clone().ok_or(Error::NoHome),
            (Setting::Server, given) => {
                let mut server = given.unwrap_or_else(|| self.default_server());
                // The bridge and the client add a path that starts with a `/`.
                server.text = server.text.trim().trim_end_matches('/').to_owned();

                Ok(server)
            }
            (_, Some(value)) => Ok(value),
            (Setting::Store, None) => self.default_store().map(default),
            (Setting::Listen, None) => Ok(default(DEFAULT_LISTEN.to_owned())),
            (Setting::LockAfter, None) => Ok(default(DEFAULT_LOCK_AFTER.to_owned())),
            (Setting::Pinentry, None) => Ok(default(DEFAULT_PINENTRY.to_owned())),
            (Setting::ClientTokenFile, None) => self.in_dir(CLIENT_TOKEN_FILE).map(default),
            (Setting::BridgeTokenFile, None) => self.in_dir(BRIDGE_TOKEN_FILE).map(default),
        }
    }

    /// Each setting that the program takes, with its value or the reason that it has none.
    pub fn every(&self) -> Vec<(Setting, Result<Value, Error>)> {
        Setting::ALL
            .into_iter()
            .filter(|setting| setting.programs().contains(&self.program))
            .map(|setting| (setting, self.get(setting)))
            .collect()
    }

    /// The folder of the vault name under the XDG data home, as a URL.
    fn default_store(&self) -> Result<String, Error> {
        let folder = self
            .environment
            .xdg_home("XDG_DATA_HOME", ".local/share")
            .ok_or(Error::NoHome)?
            .join("kessl")
            .join(&self.vault.text);

        // The folder as plain text in a URL ends at a `#` or a `?`, and its `%41` reads as `A`.
        let url = Url::from_file_path(&folder).map_err(|()| Error::Path {
            path: folder,
            reason: "is no absolute folder, so it holds no default storage".to_owned(),
        })?;

        Ok(url.into())
    }

    /// The address that the server of the vault wrote to `server.address` when it listened, or
    /// the default address when the folder holds no such file.
    fn default_server(&self) -> Value {
        let written = self.dir.as_ref().and_then(|dir| {
            let file = Path::new(&dir.text).join(SERVER_ADDRESS_FILE);
            let address = fs::read_to_string(&file).ok()?;

            Some(Value::new(
                Setting::Server,
                address.trim(),
                Source::File(file),
            ))
        });

        written.unwrap_or_else(|| Value::new(Setting::Server, DEFAULT_SERVER, Source::Default))
    }

    /// A file in the folder of the vault.
    fn in_dir(&self, file: &str) -> Result<String, Error> {
        let dir = self.dir.as_ref().ok_or(Error::NoHome)?;

        Ok(Path::new(&dir.text).join(file).display().to_string())
    }
}

fn flag_of(flags: &[(Setting, String)], setting: Setting) -> Option<&str> {
    flags
        .iter()
        .find(|(given, _)| *given == setting)
        .map(|(_, text)| text.as_str())
}

/// The vault name that no flag and no variable gives: for the client, the first line of the
/// nearest file `.kessl` from the current folder upward, and else `default`.
fn default_vault(program: Program, environment: &Environment) -> Result<Value, Error> {
    let vault_file = match program {
        Program::Client => environment
            .current_dir
            .as_deref()
            .and_then(nearest_vault_file),
        Program::Server | Program::Bridge => None,
    };
    let Some(file) = vault_file else {
        return Ok(Value::new(Setting::Vault, DEFAULT_VAULT, Source::Default));
    };

    let text = fs::read_to_string(&file).map_err(|error| Error::Path {
        path: file.clone(),
        reason: error.to_string(),
    })?;
    let name = text.lines().next().unwrap_or_default().trim();

    Ok(Value::new(Setting::Vault, name, Source::File(file)))
}

fn nearest_vault_file(current_dir: &Path) -> Option<PathBuf> {
    current_dir
        .ancestors()
        .map(|folder| folder.join(VAULT_FILE))
        .find(|file| file.is_file())
}

/// A vault name is a folder name, so it has lowercase letters, digits, `-`, and `_`, from 1 to
/// 64 characters.
fn check_vault_name(vault: &Value) -> Result<(), Error> {
    let allowed =
        |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_".contains(&byte);
    if (1..=64).contains(&vault.text.len()) && vault.text.bytes().all(allowed) {
        return Ok(());
    }

    Err(vault.refused(
        "a vault name has lowercase letters, digits, `-`, and `_`, from 1 to 64 characters",
    ))
}

/// The folder of the vault name under the XDG config home.
fn default_dir(environment: &Environment, vault: &str) -> Option<Value> {
    let folder = environment
        .xdg_home("XDG_CONFIG_HOME", ".config")?
        .join("kessl")
        .join(vault);

    Some(Value::new(
        Setting::Dir,
        folder.display().to_string(),
        Source::Default,
    ))
}

/// The config file of a folder, or `None` for a folder that holds none.
fn read_config_file(dir: &Path) -> Result<Option<ConfigFile>, Error> {
    let path = dir.join(CONFIG_FILE);

    match fs::read_to_string(&path) {
        Ok(text) => ConfigFile::parse(path, &text).map(Some),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::Path {
            path,
            reason: error.to_string(),
        }),
    }
}
