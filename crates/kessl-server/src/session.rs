//! The session of a CTAP request: load the passkeys of the site, run the request, store, answer.

use kessl_vault::{Entry, Error, Secret, Vault};

use crate::passkey::{self, Passkey, SecurityKey};

/// Answers one CTAP request with the CTAP response: the status byte, then the CBOR data. It gives
/// `None` when the security key stays silent.
///
/// `soft-fido2-ctap` calls its storage without `async`, so the request runs against the passkeys
/// of its site in memory. What the request changed is in the vault before the response goes out.
pub(crate) async fn answer(
    vault: &Vault,
    security_key: &mut SecurityKey,
    request: &[u8],
    now: u64,
) -> Result<Option<Vec<u8>>, Error> {
    let passkeys = match passkey::site_of(request) {
        Some(site) => load(vault, &site).await?,
        None => Vec::new(),
    };

    let answer = security_key.answer(request, passkeys, now);
    for passkey in &answer.store {
        vault.put(&entry_of(passkey, now)).await?;
    }
    for passkey in &answer.delete {
        vault
            .delete(passkey.site(), &hex::encode(passkey.id()))
            .await?;
    }

    Ok(answer.response)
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

/// The entry of a passkey. Its id is the lowercase hex of the credential id.
fn entry_of(passkey: &Passkey, now: u64) -> Entry {
    let secret = Secret::Passkey {
        credential: passkey.as_bytes().to_vec(),
    };
    let name = passkey.user_name().unwrap_or_default();
    let mut entry = Entry::new(passkey.site(), name, secret, now);
    entry.id = hex::encode(passkey.id());

    entry
}
