//! The client token and the service key, which are secrets and so no settings.

use std::path::PathBuf;
use std::{env, fs};

use kessl_core::client::{Address, Pairing};
use kessl_core::settings::{Machine, Setting, Source};

use crate::failure::{Failure, WRONG_TOKEN};
use crate::server::TIMEOUT;

/// The name of this client among the pairings that the clients of its user keep.
pub const PROGRAM: &str = "kessl";

const TOKEN_VARIABLE: &str = "KESSL_TOKEN";
const SERVICE_KEY_VARIABLE: &str = "KESSL_SERVICE_KEY";

/// The client token: the file of `--client-token-file`, then the variable `KESSL_TOKEN`, then
/// the file that the setting `client-token-file` names, then the client token of the pairing.
/// A client with none of them pairs itself over the socket of the vault.
///
/// The token stays in its variable, in its own file, and in the pairing.
pub fn client_token(
    settings: &Machine,
    kept: Option<&(Pairing, PathBuf)>,
    address: &Address,
    vault: &str,
) -> Result<String, Failure> {
    let no_token = |reason: String| Failure::new(WRONG_TOKEN, "no_token", reason);
    // The setting has no default, so it has a value only when a flag, a variable, or the config
    // file gives one.
    let file = settings.get(Setting::ClientTokenFile).ok();

    let by_flag = matches!(&file, Some(file) if file.source == Source::Flag);
    let in_variable = env::var(TOKEN_VARIABLE)
        .ok()
        .filter(|token| !token.is_empty());
    if let (false, Some(token)) = (by_flag, in_variable) {
        return Ok(token.trim().to_owned());
    }

    if let Some(file) = file {
        let token = fs::read_to_string(&file.text).map_err(|error| {
            no_token(format!(
                "cannot read the client token in {}: {error}",
                file.text
            ))
        })?;

        return Ok(token.trim().to_owned());
    }

    // The client token of a pairing goes only to the server of that pairing.
    let paired_here = kept.filter(|(pairing, _)| match (&pairing.server, address) {
        (Some(server), Address::Url(url)) => server == url,
        (None, Address::Socket(_)) => true,
        _ => false,
    });
    match paired_here {
        Some((pairing, _)) => Ok(pairing.token.clone()),
        None => pair_here(address, vault),
    }
}

/// The service key of an agent, in the variable `KESSL_SERVICE_KEY`. The client sends it in place
/// of the client token, so it wins over every source of the client token.
pub fn service_key() -> Option<String> {
    let key = env::var(SERVICE_KEY_VARIABLE).ok()?;

    Some(key.trim().to_owned()).filter(|key| !key.is_empty())
}

/// Pairs this client with the server of its own user, over the socket of the vault, with the
/// access `full` and no pairing code, and keeps the pairing. A client that reaches its server
/// over the network pairs with a pairing URL.
fn pair_here(address: &Address, vault: &str) -> Result<String, Failure> {
    let Address::Socket(_) = address else {
        let reason = format!(
            "this client is not paired with the server at {address}: `kessl pair <url>` pairs it"
        );
        return Err(Failure::new(WRONG_TOKEN, "no_token", reason));
    };
    let file = kessl_core::client::pairing_file(PROGRAM, vault)?;

    let pairing = kessl_core::client::pair_here(address, PROGRAM, "full", TIMEOUT)?;
    pairing.write(&file)?;

    Ok(pairing.token)
}
