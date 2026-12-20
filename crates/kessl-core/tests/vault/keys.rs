use kessl_core::vault::{Error, KeyPair};

#[test]
fn a_key_pair_turns_to_text_and_back() {
    let key_pair = KeyPair::generate();

    let text = key_pair.to_text();
    let same = KeyPair::from_text(&text).unwrap();

    assert_eq!(same.to_text(), text);
}

#[test]
fn the_text_of_a_key_pair_is_an_age_pq_identity() {
    let text = KeyPair::generate().to_text();

    assert!(text.starts_with("AGE-SECRET-KEY-PQ-1"));
    assert!(text.parse::<age::pq::Identity>().is_ok());
}

#[test]
fn every_new_key_pair_is_different() {
    assert_ne!(KeyPair::generate().to_text(), KeyPair::generate().to_text());
}

#[test]
fn text_that_is_no_key_pair_is_refused() {
    let result = KeyPair::from_text("AGE-SECRET-KEY-PQ-1NOTAKEY");

    assert!(matches!(result, Err(Error::InvalidKey)));
}

#[test]
fn a_pin_file_opens_only_with_its_pin() {
    let key_pair = KeyPair::generate();

    let file = key_pair.to_pin_file("1234").unwrap();
    let same = KeyPair::from_pin_file(&file, "1234").unwrap();

    assert!(KeyPair::is_pin_file(&file));
    assert!(!KeyPair::is_pin_file(key_pair.to_text().as_bytes()));
    assert_eq!(same.to_text(), key_pair.to_text());
    assert!(matches!(
        KeyPair::from_pin_file(&file, "4321"),
        Err(Error::WrongPin)
    ));
}
