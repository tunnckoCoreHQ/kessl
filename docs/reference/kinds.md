---
description: The kinds of entries, what each one holds, and the recipes of the generator.
---

# Kinds

The kind of an entry says what its secret holds and what the server does with it. Every kind is stored and encrypted the same way.

| Kind | Secret | What the server does |
| --- | --- | --- |
| `note` | `text` | Returns the text |
| `api_key` | `key` | Returns the key |
| `password` | `username`, which is optional, and `password` | Returns them |
| `totp` | `key` in base32, `digits`, `period`, `algorithm` | Returns the current code |
| `hotp` | `key` in base32, `digits`, `counter`, `algorithm` | Returns the code of the counter, then stores the counter plus one |
| `passkey` | `credential`: the WebAuthn credential, in base64 | Signs a login and gives a PRF output. It never returns the credential. |
| `seed` | `seed`: 32 random bytes, in base64 | Returns a derived key for a context |

- A code has from 6 to 8 digits, and its `algorithm` is `sha1`, `sha256`, or `sha512`. The key can be in lowercase, in groups with spaces, or with padding. The server refuses a `totp` or `hotp` secret that cannot give a code when it stores the secret.
- A derived key comes from HKDF with SHA-256 over the seed, with no salt and with the context as the info. It has from 1 to 8160 bytes. The same seed and the same context always give the same key.
- The server never gives the code of one `hotp` counter twice, so an entry at the counter 18446744073709551615, the end of 64 bits, gives no code.

## Recipes

The generator makes a new random secret from a recipe, and it stores nothing. One recipe makes 1024 characters or words at most.

| Recipe | What it makes |
| --- | --- |
| `characters` | Random characters from the chosen sets, with at least one of each set. The sets are `lowercase`, `uppercase`, `digits`, and `symbols`, and the symbols are `!@#$%^&*`. |
| `pronounceable` | A word of lowercase letters: a consonant and a vowel in turn |
| `mask` | A pattern. In it, `?l` is a lowercase letter, `?u` an uppercase letter, `?d` a digit, `?s` a symbol, `?a` any of these, and `??` a question mark. Every other character stands for itself. |
| `phrase` | Words of the EFF long list, with a separator |
| `bip39` | A BIP39 mnemonic of 12, 15, 18, 21, or 24 English words |
| `uuid` | A random UUID of version 4 |
