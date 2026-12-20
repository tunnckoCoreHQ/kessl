//! The value of a setting, and the place that gave it.

use std::fmt::Display;
use std::path::PathBuf;
use std::str::FromStr;

use crate::settings::error::Error;
use crate::settings::setting::Setting;

/// The place that gave the value of a setting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Flag,
    Variable,
    File(PathBuf),
    /// The pairing that a client keeps in this file. Only a client takes a value from it.
    Pairing(PathBuf),
    Default,
}

/// The value of one setting as text, and the place that gave it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Value {
    pub setting: Setting,
    pub text: String,
    pub source: Source,
}

impl Value {
    pub fn new(setting: Setting, text: impl Into<String>, source: Source) -> Self {
        Self {
            setting,
            text: text.into(),
            source,
        }
    }

    /// The place in words: `the flag --listen`, `the variable KESSL_LISTEN`, `the file <path>`,
    /// or `the default`.
    pub fn place(&self) -> String {
        match &self.source {
            Source::Flag => format!("the flag {}", self.setting.flag()),
            Source::Variable => format!("the variable {}", self.setting.variable()),
            Source::File(file) => format!("the file {}", file.display()),
            Source::Pairing(file) => format!("the pairing {}", file.display()),
            Source::Default => "the default".to_owned(),
        }
    }

    /// The value as the type that a program needs, or an error that names the place.
    pub fn parse<T>(&self) -> Result<T, Error>
    where
        T: FromStr,
        T::Err: Display,
    {
        self.text.parse().map_err(|reason| self.refused(reason))
    }

    /// The error for a value that its setting cannot take.
    pub fn refused(&self, reason: impl Display) -> Error {
        Error::Value {
            place: self.place(),
            name: self.setting.name(),
            text: self.text.clone(),
            reason: reason.to_string(),
        }
    }
}
