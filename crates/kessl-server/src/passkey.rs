//! Every rule of the server for the kind `passkey`. The handlers of the entries call it for an
//! entry of every kind, so no handler names a kind.
//!
//! The site and the id of a passkey entry come from its credential, a read never gives the
//! credential, and the route of the bridge runs each CTAP request against the passkeys of its
//! site. A server without the cargo feature `passkey` cannot read a credential, so it answers a
//! passkey and a CTAP request with `501`.

// @lat: [[passkeys#The passkey rules of the server]]

#[cfg(feature = "passkey")]
use axum::body::Bytes;
#[cfg(feature = "passkey")]
use axum::extract::State;
#[cfg(feature = "passkey")]
use axum::http::{StatusCode, header};
#[cfg(feature = "passkey")]
use axum::response::{IntoResponse, Response};
use kessl_core::api::{ErrorCode, NewEntry, OnlyKind, ShownEntry, ShownSecret};
use kessl_core::vault::{Entry, Secret};
#[cfg(feature = "passkey")]
use kessl_core::vault::{Error, Vault};
#[cfg(feature = "passkey")]
use kessl_fido::passkey::{Answer, Passkey, SecurityKey, site_of};

use crate::api::ApiError;
#[cfg(feature = "passkey")]
use crate::server::{Server, Unlocked};

/// The entry that a client adds. A passkey takes the id of its credential.
pub(crate) fn new_entry(new: NewEntry, now: u64) -> Result<Entry, ApiError> {
    let mut entry = Entry::new(&new.site, &new.name, new.secret, now);
    if let Some(id) = id_in(&entry.site, &entry.secret)? {
        entry.id = id;
    }

    Ok(entry)
}

/// Refuses a new secret for the entry `id` of `site` when the secret is a passkey with another
/// site or another id.
pub(crate) fn check_replacement(site: &str, id: &str, secret: &Secret) -> Result<(), ApiError> {
    match id_in(site, secret)? {
        Some(id_of_passkey) if id_of_passkey != id => Err(invalid_passkey()),
        _ => Ok(()),
    }
}

/// An entry as a read shows it: with its secret, but a passkey with its kind alone, because the
/// server never gives a credential.
pub(crate) fn shown(entry: Entry) -> ShownEntry {
    let secret = match entry.secret {
        Secret::Passkey { .. } => ShownSecret::Passkey(OnlyKind::Passkey),
        secret => ShownSecret::Secret(secret),
    };

    ShownEntry {
        id: entry.id,
        site: entry.site,
        name: entry.name,
        created: entry.created,
        updated: entry.updated,
        secret,
    }
}

/// Answers one CTAP request of the bridge: `200` with the status byte, then the CBOR data. When the
/// security key stays silent, it answers `202` with no body.
#[cfg(feature = "passkey")]
pub(crate) async fn ctap(State(server): State<Server>, body: Bytes) -> Result<Response, ApiError> {
    let mut unlocked = server.unlocked_or_ask().await?;
    let Unlocked {
        vault,
        security_key,
        ..
    } = &mut *unlocked;

    let answer = answer(vault, security_key, &body, server.now()).await?;
    if answer.used_passkey {
        server.start_idle_time();
    }
    let Some(response) = answer.response else {
        return Ok(StatusCode::ACCEPTED.into_response());
    };

    Ok((
        [(header::CONTENT_TYPE, "application/octet-stream")],
        response,
    )
        .into_response())
}

/// A server without the passkey logic answers no CTAP request, and it asks for no PIN first.
#[cfg(not(feature = "passkey"))]
pub(crate) async fn ctap() -> ApiError {
    no_passkeys()
}

// @lat: [[passkeys#One CTAP request]]
/// Answers one CTAP request with the answer of the security key, and stores what the request
/// changed.
///
/// `soft-fido2-ctap` calls its storage without `async`, so the request runs against the passkeys
/// of its site in memory. What the request changed is in the vault before the response goes out.
#[cfg(feature = "passkey")]
async fn answer(
    vault: &Vault,
    security_key: &mut SecurityKey,
    request: &[u8],
    now: u64,
) -> Result<Answer, Error> {
    let passkeys = match site_of(request) {
        Some(site) => load(vault, &site).await?,
        None => Vec::new(),
    };

    let answer = security_key.answer(request, passkeys, now);
    for passkey in &answer.store {
        vault.put(&entry_of(passkey, now)).await?;
    }
    for passkey in &answer.delete {
        vault.delete(passkey.site(), &id_of(passkey)).await?;
    }

    Ok(answer)
}

#[cfg(feature = "passkey")]
async fn load(vault: &Vault, site: &str) -> Result<Vec<Passkey>, Error> {
    let passkeys = vault
        .list(site)
        .await?
        .into_iter()
        .filter_map(|entry| match entry.secret {
            Secret::Passkey { credential } => Passkey::from_bytes(credential),
            _ => None,
        })
        .collect();

    Ok(passkeys)
}

/// The entry of a passkey that a CTAP request made or changed.
#[cfg(feature = "passkey")]
fn entry_of(passkey: &Passkey, now: u64) -> Entry {
    let secret = Secret::Passkey {
        credential: passkey.as_bytes().to_vec(),
    };
    let name = passkey.user_name().unwrap_or_default();
    let mut entry = Entry::new(passkey.site(), name, secret, now);
    entry.id = id_of(passkey);

    entry
}

/// The id of the entry of a secret that a client sent, when the secret is a passkey. A passkey
/// whose credential does not parse, or whose site is not `site`, is one that no login finds.
#[cfg(feature = "passkey")]
fn id_in(site: &str, secret: &Secret) -> Result<Option<String>, ApiError> {
    let Secret::Passkey { credential } = secret else {
        return Ok(None);
    };

    match Passkey::from_bytes(credential.clone()) {
        Some(passkey) if passkey.site() == site => Ok(Some(id_of(&passkey))),
        _ => Err(invalid_passkey()),
    }
}

/// A server without the passkey logic cannot read a credential, so it takes no passkey.
#[cfg(not(feature = "passkey"))]
fn id_in(_: &str, secret: &Secret) -> Result<Option<String>, ApiError> {
    match secret {
        Secret::Passkey { .. } => Err(no_passkeys()),
        _ => Ok(None),
    }
}

/// The id of the entry of a passkey: the lowercase hex of its credential id.
#[cfg(feature = "passkey")]
fn id_of(passkey: &Passkey) -> String {
    hex::encode(passkey.id())
}

fn invalid_passkey() -> ApiError {
    ApiError::new(
        ErrorCode::InvalidSecret,
        "the credential is no passkey of this site and id",
    )
}

#[cfg(not(feature = "passkey"))]
fn no_passkeys() -> ApiError {
    ApiError::new(
        ErrorCode::NoPasskeys,
        "the server has no passkey logic: it is built without the cargo feature `passkey`",
    )
}
