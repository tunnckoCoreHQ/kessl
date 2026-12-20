//! The client token, which is a secret and so no setting.

use std::{env, fs};

use kessl_settings::{Machine, Setting, Source};

use crate::failure::{Failure, WRONG_TOKEN};

const TOKEN_VARIABLE: &str = "KESSL_TOKEN";

/// The client token: the file of `--client-token-file`, then the variable `KESSL_TOKEN`, then
/// the file that the setting `client-token-file` names.
///
/// The token stays in its variable and in its own file.
pub fn client_token(settings: &Machine) -> Result<String, Failure> {
    let no_token = |reason: String| Failure::new(WRONG_TOKEN, "no_token", reason);
    let file = settings.get(Setting::ClientTokenFile);

    let by_flag = matches!(&file, Ok(file) if file.source == Source::Flag);
    let in_variable = env::var(TOKEN_VARIABLE)
        .ok()
        .filter(|token| !token.is_empty());
    if let (false, Some(token)) = (by_flag, in_variable) {
        return Ok(token.trim().to_owned());
    }

    let file = file.map_err(|error| no_token(error.to_string()))?.text;
    let token = fs::read_to_string(&file)
        .map_err(|error| no_token(format!("cannot read the client token in {file}: {error}")))?;

    Ok(token.trim().to_owned())
}
