//! The generator: it makes a new random secret from a recipe and stores nothing.

use std::collections::BTreeSet;

use diceware_wordlists::EFF_LONG_WORDLIST;
use rand::{Rng, RngExt, seq::SliceRandom};
use serde::{Deserialize, Serialize};

use crate::vault::Error;

const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*";
const CONSONANTS: &str = "bcdfghjklmnpqrstvwxyz";
const VOWELS: &str = "aeiou";

/// The most characters or words that one recipe makes.
const MAX_LENGTH: usize = 1024;

/// What the generator makes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "recipe", rename_all = "snake_case")]
pub enum Recipe {
    /// Random characters from the chosen sets, with one of each set at least.
    Characters {
        length: usize,
        sets: BTreeSet<CharacterSet>,
    },
    /// A word of lowercase letters: a consonant and a vowel in turn.
    Pronounceable { length: usize },
    /// A pattern. `?l` is a lowercase letter, `?u` an uppercase letter, `?d`
    /// a digit, `?s` a symbol, `?a` any of these, and `??` a question mark.
    /// Every other character stands for itself.
    Mask { mask: String },
    /// Words of the EFF long list.
    Phrase { words: usize, separator: String },
    /// A BIP39 mnemonic of 12, 15, 18, 21, or 24 English words.
    Bip39 { words: usize },
    /// A random UUID of version 4.
    Uuid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CharacterSet {
    Lowercase,
    Uppercase,
    Digits,
    /// The symbols `!@#$%^&*`, which most websites take.
    Symbols,
}

impl CharacterSet {
    fn characters(self) -> &'static str {
        match self {
            Self::Lowercase => LOWERCASE,
            Self::Uppercase => UPPERCASE,
            Self::Digits => DIGITS,
            Self::Symbols => SYMBOLS,
        }
    }
}

/// Makes a new random secret from a recipe.
pub fn generate(recipe: &Recipe) -> Result<String, Error> {
    match recipe {
        Recipe::Characters { length, sets } => characters(*length, sets),
        Recipe::Pronounceable { length } => pronounceable(*length),
        Recipe::Mask { mask } => masked(mask),
        Recipe::Phrase { words, separator } => phrase(*words, separator),
        Recipe::Bip39 { words } => bip39(*words),
        Recipe::Uuid => Ok(uuid()),
    }
}

fn characters(length: usize, sets: &BTreeSet<CharacterSet>) -> Result<String, Error> {
    if sets.is_empty() {
        return Err(Error::InvalidRecipe("no set of characters is chosen"));
    }
    if !(sets.len()..=MAX_LENGTH).contains(&length) {
        let reason = "the length is from one character for each set to 1024";
        return Err(Error::InvalidRecipe(reason));
    }

    let mut rng = rand::rng();
    let every_set: String = sets.iter().map(|set| set.characters()).collect();

    let mut characters: Vec<char> = sets
        .iter()
        .map(|set| pick(set.characters(), &mut rng))
        .collect();
    while characters.len() < length {
        characters.push(pick(&every_set, &mut rng));
    }
    characters.shuffle(&mut rng);

    Ok(characters.into_iter().collect())
}

fn pronounceable(length: usize) -> Result<String, Error> {
    if !(1..=MAX_LENGTH).contains(&length) {
        return Err(Error::InvalidRecipe("the length is from 1 to 1024"));
    }

    let mut rng = rand::rng();
    let word = (0..length)
        .map(|position| match position % 2 {
            0 => pick(CONSONANTS, &mut rng),
            _ => pick(VOWELS, &mut rng),
        })
        .collect();

    Ok(word)
}

fn masked(mask: &str) -> Result<String, Error> {
    let mut rng = rand::rng();
    let every_set = [LOWERCASE, UPPERCASE, DIGITS, SYMBOLS].concat();

    let mut made = String::new();
    let mut places = 0;
    let mut pattern = mask.chars();
    while let Some(character) = pattern.next() {
        places += 1;
        if places > MAX_LENGTH {
            return Err(Error::InvalidRecipe("a mask makes 1024 characters at most"));
        }

        if character != '?' {
            made.push(character);
            continue;
        }

        let set = match pattern.next() {
            Some('l') => LOWERCASE,
            Some('u') => UPPERCASE,
            Some('d') => DIGITS,
            Some('s') => SYMBOLS,
            Some('a') => &every_set,
            Some('?') => "?",
            _ => {
                let reason = "after `?` a mask has one of l, u, d, s, a, or ?";
                return Err(Error::InvalidRecipe(reason));
            }
        };
        made.push(pick(set, &mut rng));
    }

    Ok(made)
}

fn phrase(words: usize, separator: &str) -> Result<String, Error> {
    if !(1..=MAX_LENGTH).contains(&words) {
        return Err(Error::InvalidRecipe("a phrase has from 1 to 1024 words"));
    }

    let mut rng = rand::rng();
    let chosen: Vec<&str> = (0..words)
        .map(|_| EFF_LONG_WORDLIST[rng.random_range(..EFF_LONG_WORDLIST.len())])
        .collect();

    Ok(chosen.join(separator))
}

fn bip39(words: usize) -> Result<String, Error> {
    if !matches!(words, 12 | 15 | 18 | 21 | 24) {
        let reason = "a BIP39 mnemonic has 12, 15, 18, 21, or 24 words";
        return Err(Error::InvalidRecipe(reason));
    }

    // Every 3 words hold 4 bytes of entropy.
    let mut entropy = vec![0u8; words / 3 * 4];
    rand::rng().fill(&mut entropy[..]);
    let mnemonic =
        bip39::Mnemonic::from_entropy(&entropy).expect("BIP39 takes the entropy of 12 to 24 words");

    Ok(mnemonic.to_string())
}

fn uuid() -> String {
    let random_bytes = rand::rng().random();

    uuid::Builder::from_random_bytes(random_bytes)
        .into_uuid()
        .to_string()
}

/// One random character of a set of ASCII characters.
fn pick(set: &str, rng: &mut impl Rng) -> char {
    let characters = set.as_bytes();

    characters[rng.random_range(..characters.len())] as char
}
