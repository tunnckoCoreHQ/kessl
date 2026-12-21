//! What the vault does with the secret of an entry: the codes and the derived keys.

use hkdf::Hkdf;
use sha2::Sha256;

use crate::vault::{Algorithm, Error, Secret, Vault};

/// HKDF with SHA-256 gives 255 blocks of 32 bytes at most.
const MAX_DERIVED_KEY_LENGTH: usize = 255 * 32;

impl Vault<Secret> {
    /// The current code of a `totp` entry, or the next code of a `hotp` entry.
    /// A `hotp` entry gets its new counter stored. When another writer changed the entry at the
    /// same moment, the vault reads the counter again, so no two requests get the code of one
    /// counter. `now` is the seconds since the Unix epoch.
    pub async fn code(&self, site: &str, id: &str, now: u64) -> Result<String, Error> {
        loop {
            let mut entry = self.get(site, id).await?;

            let (key, digits, counter, algorithm) = match &mut entry.secret {
                Secret::Totp {
                    key,
                    digits,
                    period,
                    algorithm,
                } => return code_at(key, *digits, *algorithm, *period, now),
                Secret::Hotp {
                    key,
                    digits,
                    counter,
                    algorithm,
                } => (key, digits, counter, algorithm),
                _ => return Err(Error::WrongKind),
            };

            // The counter after `u64::MAX` has no value, so that counter gives no code, and the
            // code of no counter comes twice.
            if *counter == u64::MAX {
                return Err(Error::InvalidSecret("the counter is at its end"));
            }
            // A TOTP code is the HOTP code of its time step. With a period of one second,
            // the time step is the counter.
            let code = code_at(key, *digits, *algorithm, 1, *counter)?;

            *counter += 1;
            entry.updated = now;
            match self.put(&entry).await {
                Err(Error::Changed) => continue,
                stored => stored?,
            }

            return Ok(code);
        }
    }

    /// The derived key of a `seed` entry for a context: HKDF with SHA-256
    /// over the seed, with no salt, and with the context as the info.
    pub async fn derive_key(
        &self,
        site: &str,
        id: &str,
        context: &str,
        length: usize,
    ) -> Result<Vec<u8>, Error> {
        let entry = self.get(site, id).await?;
        let Secret::Seed { seed } = entry.secret else {
            return Err(Error::WrongKind);
        };
        if !(1..=MAX_DERIVED_KEY_LENGTH).contains(&length) {
            return Err(Error::InvalidLength);
        }

        let mut key = vec![0; length];
        Hkdf::<Sha256>::new(None, &seed)
            .expand(context.as_bytes(), &mut key)
            .map_err(|_| Error::InvalidLength)?;

        Ok(key)
    }
}

/// Checks that the secret of an entry can be used: a `totp` or `hotp` secret that gives a code.
/// The server checks a secret with it when it stores the secret, so a secret that cannot give a
/// code never reaches the storage. Every other kind passes.
pub fn check_secret(secret: &Secret) -> Result<(), Error> {
    match secret {
        Secret::Totp {
            key,
            digits,
            period,
            algorithm,
        } => code_at(key, *digits, *algorithm, *period, 0).map(drop),
        Secret::Hotp {
            key,
            digits,
            algorithm,
            ..
        } => code_at(key, *digits, *algorithm, 1, 0).map(drop),
        _ => Ok(()),
    }
}

fn code_at(
    key: &str,
    digits: u8,
    algorithm: Algorithm,
    period: u64,
    time: u64,
) -> Result<String, Error> {
    if !(6..=8).contains(&digits) {
        return Err(Error::InvalidSecret("a code has from 6 to 8 digits"));
    }
    if period == 0 {
        return Err(Error::InvalidSecret("the period is zero"));
    }

    // Websites show a key in lowercase, in groups, or with padding.
    let key: String = key
        .chars()
        .filter(|character| !matches!(character, ' ' | '='))
        .collect();
    let key = totp_rs::Secret::try_from_base32(key.to_ascii_uppercase())
        .map_err(|_| Error::InvalidSecret("the key is not base32"))?;
    if key.as_bytes().is_empty() {
        return Err(Error::InvalidSecret("the key is empty"));
    }

    let algorithm = match algorithm {
        Algorithm::Sha1 => totp_rs::Algorithm::SHA1,
        Algorithm::Sha256 => totp_rs::Algorithm::SHA256,
        Algorithm::Sha512 => totp_rs::Algorithm::SHA512,
    };
    // `build` refuses a key under 128 bits, and many websites give 80 bits.
    let totp = totp_rs::Builder::new()
        .with_algorithm(algorithm)
        .with_digits(digits)
        .with_secret(key)
        .with_step_duration(period)
        .build_noncompliant();

    Ok(totp.generate(time).to_string())
}
