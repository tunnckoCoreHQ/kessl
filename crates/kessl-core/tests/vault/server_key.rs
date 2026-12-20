//! The sealed server key: the seal, the PIN, and the open, with a key protection of the test.

use std::io;

use kessl_core::vault::{
    Error, KeyPair, KeyProtection, UnsealedServerKey, check_pin, open_server_key, seal_server_key,
};

const PIN: &str = "1234";

/// A key protection that seals nothing, for a machine with no TPM.
struct Plain;

impl KeyProtection for Plain {
    fn seal(&self, server_key: &[u8]) -> io::Result<Vec<u8>> {
        Ok(server_key.to_vec())
    }

    fn unseal(&self, sealed: &[u8]) -> io::Result<Vec<u8>> {
        Ok(sealed.to_vec())
    }
}

/// A key protection that turns the bytes around, so the sealed bytes are not the ones it took.
struct Reversed;

impl KeyProtection for Reversed {
    fn seal(&self, server_key: &[u8]) -> io::Result<Vec<u8>> {
        Ok(server_key.iter().rev().copied().collect())
    }

    fn unseal(&self, sealed: &[u8]) -> io::Result<Vec<u8>> {
        Ok(sealed.iter().rev().copied().collect())
    }
}

/// A key protection that fails, as on a machine whose TPM is gone.
struct Broken;

impl KeyProtection for Broken {
    fn seal(&self, _: &[u8]) -> io::Result<Vec<u8>> {
        Err(io::Error::other("this machine seals nothing"))
    }

    fn unseal(&self, _: &[u8]) -> io::Result<Vec<u8>> {
        Err(io::Error::other("this machine unseals nothing"))
    }
}

#[test]
fn a_server_key_with_a_pin_opens_only_with_its_pin() {
    let server_key = KeyPair::generate();

    let sealed = seal_server_key(&Plain, &server_key, Some(PIN)).unwrap();
    let unsealed = UnsealedServerKey::unseal(&Plain, &sealed).unwrap();

    assert!(unsealed.has_pin());
    assert!(matches!(unsealed.open(None), Err(Error::PinNeeded)));
    assert!(matches!(unsealed.open(Some("4321")), Err(Error::WrongPin)));
    let opened = unsealed.open(Some(PIN)).unwrap();
    assert_eq!(opened.to_text(), server_key.to_text());
}

#[test]
fn a_server_key_with_no_pin_opens_with_the_key_protection_alone() {
    let server_key = KeyPair::generate();

    let sealed = seal_server_key(&Plain, &server_key, None).unwrap();
    let unsealed = UnsealedServerKey::unseal(&Plain, &sealed).unwrap();

    assert!(!unsealed.has_pin());
    assert_eq!(unsealed.open(None).unwrap().to_text(), server_key.to_text());
    let with_a_pin = unsealed.open(Some(PIN)).unwrap();
    assert_eq!(
        with_a_pin.to_text(),
        server_key.to_text(),
        "it ignores a PIN"
    );
}

#[test]
fn only_the_key_protection_that_sealed_a_server_key_opens_it() {
    let server_key = KeyPair::generate();

    let sealed = seal_server_key(&Reversed, &server_key, None).unwrap();

    assert_ne!(sealed, server_key.to_text().into_bytes());
    let opened = open_server_key(&Reversed, &sealed, None).unwrap();
    assert_eq!(opened.to_text(), server_key.to_text());
    let other = open_server_key(&Plain, &sealed, None);
    assert!(matches!(other, Err(Error::InvalidServerKey)));
}

#[test]
fn a_key_protection_that_fails_seals_and_opens_nothing() {
    let server_key = KeyPair::generate();

    let sealed = seal_server_key(&Broken, &server_key, None);
    let opened = open_server_key(&Broken, b"sealed", None);

    assert!(matches!(sealed, Err(Error::Protection(_))));
    assert!(matches!(opened, Err(Error::Protection(_))));
}

#[test]
fn a_pin_under_4_characters_is_refused_before_the_seal() {
    let server_key = KeyPair::generate();

    let short = seal_server_key(&Broken, &server_key, Some("äöü"));

    assert!(matches!(short, Err(Error::ShortPin)));
    assert!(matches!(check_pin("äöü"), Err(Error::ShortPin)));
    assert!(check_pin("äöü1").is_ok());
}

#[test]
fn unsealed_bytes_that_are_no_server_key_open_nothing() {
    let no_key = UnsealedServerKey::unseal(&Plain, b"AGE-SECRET-KEY-PQ-1NOTAKEY").unwrap();
    let no_text = UnsealedServerKey::unseal(&Plain, &[0xff, 0xfe]).unwrap();

    assert!(!no_key.has_pin());
    assert!(matches!(no_key.open(None), Err(Error::InvalidServerKey)));
    assert!(matches!(no_text.open(None), Err(Error::InvalidServerKey)));
}
