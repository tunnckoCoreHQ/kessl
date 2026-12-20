//! The kind `passkey`: the security key that answers a browser with the passkeys of the vault, and
//! the rules of the entries of this kind.
//!
//! The rest of the server names no credential. The module `ctap` holds the passkey logic.

mod ctap;

use kessl_vault::{Entry, Error, Secret, Vault};
use serde_json::{Value, json};

use self::ctap::Passkey;
pub use self::ctap::SecurityKey;

/// What the security key answers to one CTAP request.
pub struct Answer {
    /// The CTAP response: the status byte, then the CBOR data. It is `None` when the security key
    /// stays silent.
    pub response: Option<Vec<u8>>,
    /// Whether the request made a passkey or signed with one.
    pub used_passkey: bool,
}

/// A secret of the kind `passkey` that is no passkey of the site and the id of its entry.
pub(crate) struct InvalidPasskey;

impl SecurityKey {
    /// Answers one CTAP request, and stores what the request changed. `now` is the seconds since
    /// the Unix epoch.
    ///
    /// `soft-fido2-ctap` calls its storage without `async`, so the request runs against the
    /// passkeys of its site in memory. What the request changed is in the vault before the
    /// response goes out.
    pub async fn answer(
        &mut self,
        vault: &Vault,
        request: &[u8],
        now: u64,
    ) -> Result<Answer, Error> {
        let passkeys = match ctap::site_of(request) {
            Some(site) => load(vault, &site).await?,
            None => Vec::new(),
        };

        let answer = self.answer_with(request, passkeys, now);
        for passkey in &answer.store {
            vault.put(&entry_of(passkey, now)).await?;
        }
        for passkey in &answer.delete {
            vault.delete(passkey.site(), &id_of(passkey)).await?;
        }

        Ok(Answer {
            response: answer.response,
            used_passkey: answer.used_passkey,
        })
    }
}

/// The id that the kind of a secret gives its entry. Only a passkey has one, and every other kind
/// gives `None`.
///
/// The id of a passkey entry is the lowercase hex of its credential id, and its site is the site
/// of the credential. A passkey that breaks this is one that no login finds.
pub(crate) fn entry_id(site: &str, secret: &Secret) -> Result<Option<String>, InvalidPasskey> {
    let Secret::Passkey { credential } = secret else {
        return Ok(None);
    };

    match Passkey::from_bytes(credential.clone()) {
        Some(passkey) if passkey.site() == site => Ok(Some(id_of(&passkey))),
        _ => Err(InvalidPasskey),
    }
}

/// Checks that a secret can be the secret of the entry with this site and id. Every secret of
/// another kind than `passkey` can.
pub(crate) fn check_entry(site: &str, id: &str, secret: &Secret) -> Result<(), InvalidPasskey> {
    match entry_id(site, secret)? {
        Some(id_of_the_passkey) if id_of_the_passkey != id => Err(InvalidPasskey),
        _ => Ok(()),
    }
}

/// What a client gets in place of the secret of a passkey: only its kind. The server signs with a
/// passkey and never gives the private key to a client. Every other kind gives `None`.
pub(crate) fn in_place_of_secret(secret: &Secret) -> Option<Value> {
    match secret {
        Secret::Passkey { .. } => Some(json!({"kind": "passkey"})),
        _ => None,
    }
}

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

fn entry_of(passkey: &Passkey, now: u64) -> Entry {
    let secret = Secret::Passkey {
        credential: passkey.as_bytes().to_vec(),
    };
    let name = passkey.user_name().unwrap_or_default();
    let mut entry = Entry::new(passkey.site(), name, secret, now);
    entry.id = id_of(passkey);

    entry
}

fn id_of(passkey: &Passkey) -> String {
    hex::encode(passkey.id())
}
