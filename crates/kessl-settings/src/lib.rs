//! The settings of kessl: their names, and the order of the places that give a value.
//!
//! A setting comes from its flag, then from its variable `KESSL_<NAME>`, then from the config
//! file, then from its default. [`Setting`] holds the names, and [`Setting::first_given`] holds
//! the order, so every host takes the same setting from the same places. A host that has no
//! flags or no config file gives none. [`Machine`] is the host of the three binaries.

mod error;
mod file;
#[cfg(unix)]
mod machine;
mod setting;
mod value;

pub use error::Error;
pub use file::{CONFIG_FILE, ConfigFile};
#[cfg(unix)]
pub use machine::{Environment, Machine};
pub use setting::{Program, Setting};
pub use value::{Source, Value};

/// The rule of the settings, for the help of a program.
pub const HELP: &str = "A setting comes from its flag, then from its variable KESSL_<NAME>, then \
from config.toml in the folder of the vault, then from its default. `kessl settings` prints each \
setting with its value and the place it came from.";
