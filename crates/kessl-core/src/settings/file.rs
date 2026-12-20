//! The config file: TOML whose keys are the names of the settings.

use std::path::{Path, PathBuf};

use crate::settings::error::Error;
use crate::settings::setting::Setting;

/// The name of the config file in the folder of the vault.
pub const CONFIG_FILE: &str = "config.toml";

/// The settings that one config file gives.
#[derive(Debug)]
pub struct ConfigFile {
    path: PathBuf,
    values: Vec<(Setting, String)>,
}

impl ConfigFile {
    /// Reads the text of a config file.
    ///
    /// A typing mistake must not pass in silence, so the file is refused when a key is no
    /// setting, when a key is a setting that finds the file, and when a value is a table, a
    /// list, or a date.
    pub fn parse(path: impl Into<PathBuf>, text: &str) -> Result<Self, Error> {
        let path = path.into();
        let refused = |reason: String| Error::Path {
            path: path.clone(),
            reason,
        };
        let table: toml::Table = text.parse().map_err(|error| refused(format!("{error}")))?;

        let mut values = Vec::new();
        for (key, value) in table {
            let Some(setting) = Setting::named(&key) else {
                let in_file: Vec<&str> = Setting::ALL
                    .into_iter()
                    .filter(|setting| setting.in_file())
                    .map(Setting::name)
                    .collect();

                return Err(refused(format!(
                    "`{key}` is no setting. The file takes: {}",
                    in_file.join(", ")
                )));
            };
            if !setting.in_file() {
                return Err(refused(format!(
                    "`{key}` finds this file, so the file cannot give it. Use {} or {}",
                    setting.flag(),
                    setting.variable()
                )));
            }

            let no_text = |kind: &str| {
                refused(format!(
                    "`{key}` is {kind}. A setting is a text, a number, `true`, or `false`"
                ))
            };
            let text = match value {
                toml::Value::String(text) => text,
                toml::Value::Integer(number) => number.to_string(),
                toml::Value::Float(number) => number.to_string(),
                toml::Value::Boolean(switch) => switch.to_string(),
                toml::Value::Datetime(_) => return Err(no_text("a date")),
                toml::Value::Array(_) => return Err(no_text("a list")),
                toml::Value::Table(_) => return Err(no_text("a table")),
            };
            values.push((setting, text));
        }

        Ok(Self { path, values })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The value that the file gives for a setting.
    pub fn get(&self, setting: Setting) -> Option<&str> {
        self.values
            .iter()
            .find(|(given, _)| *given == setting)
            .map(|(_, text)| text.as_str())
    }
}
