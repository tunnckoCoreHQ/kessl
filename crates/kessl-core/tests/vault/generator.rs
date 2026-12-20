use kessl_core::vault::{Error, Recipe, generate};
use serde_json::json;

const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*";
const VOWELS: &str = "aeiou";

/// Random text shows a fault only now and then, so each check runs many times.
const RUNS: usize = 200;

fn recipe(json: serde_json::Value) -> Recipe {
    serde_json::from_value(json).unwrap()
}

fn make(json: serde_json::Value) -> String {
    generate(&recipe(json)).unwrap()
}

fn refuses(json: serde_json::Value) -> bool {
    matches!(generate(&recipe(json)), Err(Error::InvalidRecipe(_)))
}

fn has_one_of(text: &str, set: &str) -> bool {
    text.chars().any(|character| set.contains(character))
}

#[test]
fn characters_come_from_the_chosen_sets_with_one_of_each_set_at_least() {
    let every_set = [LOWERCASE, UPPERCASE, DIGITS, SYMBOLS].concat();

    for _ in 0..RUNS {
        let made = make(json!({
            "recipe": "characters",
            "length": 8,
            "sets": ["lowercase", "uppercase", "digits", "symbols"]
        }));

        assert_eq!(made.chars().count(), 8);
        assert!(
            made.chars().all(|character| every_set.contains(character)),
            "{made}"
        );
        for set in [LOWERCASE, UPPERCASE, DIGITS, SYMBOLS] {
            assert!(has_one_of(&made, set), "{made} has none of {set}");
        }
    }
}

#[test]
fn characters_of_a_set_that_is_not_chosen_stay_out() {
    for _ in 0..RUNS {
        let made = make(json!({
            "recipe": "characters",
            "length": 40,
            "sets": ["lowercase", "digits"]
        }));

        assert_eq!(made.len(), 40);
        assert!(
            has_one_of(&made, LOWERCASE) && has_one_of(&made, DIGITS),
            "{made}"
        );
        assert!(
            !has_one_of(&made, UPPERCASE) && !has_one_of(&made, SYMBOLS),
            "{made}"
        );
    }
}

#[test]
fn characters_need_a_set_and_a_length_that_the_sets_fit_in() {
    let sets = json!(["lowercase", "uppercase", "digits", "symbols"]);

    assert!(refuses(
        json!({ "recipe": "characters", "length": 20, "sets": [] })
    ));
    assert!(refuses(
        json!({ "recipe": "characters", "length": 0, "sets": ["digits"] })
    ));
    assert!(refuses(
        json!({ "recipe": "characters", "length": 3, "sets": sets })
    ));
    assert!(refuses(
        json!({ "recipe": "characters", "length": 1025, "sets": sets })
    ));
    assert_eq!(
        make(json!({ "recipe": "characters", "length": 4, "sets": sets })).len(),
        4
    );
    assert_eq!(
        make(json!({ "recipe": "characters", "length": 1024, "sets": sets })).len(),
        1024
    );
}

#[test]
fn a_pronounceable_word_has_a_consonant_and_a_vowel_in_turn() {
    for _ in 0..RUNS {
        let made = make(json!({ "recipe": "pronounceable", "length": 11 }));

        assert_eq!(made.len(), 11);
        for (position, letter) in made.chars().enumerate() {
            let is_vowel = VOWELS.contains(letter);
            assert!(LOWERCASE.contains(letter), "{made}");
            assert_eq!(is_vowel, position % 2 == 1, "{made} at {position}");
        }
    }
}

#[test]
fn a_pronounceable_word_has_from_1_to_1024_letters() {
    assert!(refuses(json!({ "recipe": "pronounceable", "length": 0 })));
    assert!(refuses(
        json!({ "recipe": "pronounceable", "length": 1025 })
    ));
    assert_eq!(
        make(json!({ "recipe": "pronounceable", "length": 1 })).len(),
        1
    );
    assert_eq!(
        make(json!({ "recipe": "pronounceable", "length": 1024 })).len(),
        1024
    );
}

#[test]
fn a_mask_gives_one_character_of_the_named_set_at_each_place() {
    let every_set = [LOWERCASE, UPPERCASE, DIGITS, SYMBOLS].concat();
    let sets_of_the_places = [
        UPPERCASE, LOWERCASE, LOWERCASE, "-", DIGITS, DIGITS, "-", SYMBOLS, &every_set, "?", "x",
    ];

    for _ in 0..RUNS {
        let made = make(json!({ "recipe": "mask", "mask": "?u?l?l-?d?d-?s?a??x" }));

        assert_eq!(made.chars().count(), sets_of_the_places.len(), "{made}");
        for (character, set) in made.chars().zip(sets_of_the_places) {
            assert!(
                set.contains(character),
                "{made}: {character} is not of {set}"
            );
        }
    }
}

#[test]
fn a_mask_with_no_question_mark_stands_for_itself() {
    let made = make(json!({ "recipe": "mask", "mask": "kessl is a vault, ok" }));

    assert_eq!(made, "kessl is a vault, ok");
}

#[test]
fn a_mask_with_a_question_mark_before_no_set_is_refused() {
    assert!(refuses(json!({ "recipe": "mask", "mask": "?x" })));
    assert!(refuses(json!({ "recipe": "mask", "mask": "?l?" })));
}

#[test]
fn a_mask_makes_1024_characters_at_most() {
    assert!(refuses(
        json!({ "recipe": "mask", "mask": "?a".repeat(1025) })
    ));
    assert!(refuses(
        json!({ "recipe": "mask", "mask": "x".repeat(1025) })
    ));
    assert_eq!(
        make(json!({ "recipe": "mask", "mask": "?a".repeat(1024) }))
            .chars()
            .count(),
        1024
    );
}

/// The EFF long list has 7776 words, from `abacus` to `zoom`.
#[test]
fn a_phrase_has_words_of_the_eff_long_list() {
    let list = diceware_wordlists::EFF_LONG_WORDLIST;
    assert_eq!((list.len(), list[0], list[7775]), (7776, "abacus", "zoom"));

    for _ in 0..RUNS {
        let made = make(json!({ "recipe": "phrase", "words": 6, "separator": " " }));

        let words: Vec<&str> = made.split(' ').collect();
        assert_eq!(words.len(), 6, "{made}");
        assert!(words.iter().all(|word| list.contains(word)), "{made}");
    }
}

#[test]
fn a_phrase_has_the_separator_of_the_recipe_between_its_words() {
    let made = make(json!({ "recipe": "phrase", "words": 4, "separator": " / " }));
    let one_word = make(json!({ "recipe": "phrase", "words": 1, "separator": " / " }));

    assert_eq!(made.matches(" / ").count(), 3, "{made}");
    assert!(!one_word.contains(" / "), "{one_word}");
}

#[test]
fn a_phrase_has_from_1_to_1024_words() {
    assert!(refuses(
        json!({ "recipe": "phrase", "words": 0, "separator": " " })
    ));
    assert!(refuses(
        json!({ "recipe": "phrase", "words": 1025, "separator": " " })
    ));
    assert_eq!(
        make(json!({ "recipe": "phrase", "words": 1024, "separator": " " }))
            .split(' ')
            .count(),
        1024
    );
}

#[test]
fn a_bip39_mnemonic_has_the_words_of_the_recipe_and_a_right_checksum() {
    for words in [12, 15, 18, 21, 24] {
        for _ in 0..RUNS {
            let made = make(json!({ "recipe": "bip39", "words": words }));

            let mnemonic = bip39::Mnemonic::parse_normalized(&made).unwrap();
            assert_eq!(mnemonic.word_count(), words, "{made}");
            assert_eq!(mnemonic.language(), bip39::Language::English);
        }
    }
}

#[test]
fn a_bip39_mnemonic_of_another_number_of_words_is_refused() {
    for words in [0, 11, 13, 16, 25, 48] {
        assert!(
            refuses(json!({ "recipe": "bip39", "words": words })),
            "{words}"
        );
    }
}

#[test]
fn a_uuid_is_random_and_of_version_4() {
    for _ in 0..RUNS {
        let made = make(json!({ "recipe": "uuid" }));

        let uuid = uuid::Uuid::parse_str(&made).unwrap();
        assert_eq!(uuid.get_version_num(), 4);
        assert_eq!(uuid.get_variant(), uuid::Variant::RFC4122);
        assert_eq!(made, uuid.hyphenated().to_string());
    }
}

#[test]
fn every_recipe_makes_a_new_secret_each_time() {
    let recipes = [
        json!({ "recipe": "characters", "length": 24, "sets": ["lowercase", "digits"] }),
        json!({ "recipe": "pronounceable", "length": 24 }),
        json!({ "recipe": "mask", "mask": "?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a" }),
        json!({ "recipe": "phrase", "words": 6, "separator": "-" }),
        json!({ "recipe": "bip39", "words": 12 }),
        json!({ "recipe": "uuid" }),
    ];

    for recipe in recipes {
        assert_ne!(make(recipe.clone()), make(recipe.clone()), "{recipe}");
    }
}

#[test]
fn a_recipe_that_the_generator_does_not_know_is_no_recipe() {
    let unknown: Result<Recipe, _> = serde_json::from_value(json!({ "recipe": "haiku" }));

    assert!(unknown.is_err());
}
