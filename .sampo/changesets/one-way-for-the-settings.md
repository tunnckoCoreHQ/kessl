---
cargo/kessl-bridge: minor
cargo/kessl-client: minor
cargo/kessl-cli: minor
cargo/kessl-server: minor
cargo/kessl-settings: minor
cargo/kessl-vault: minor
cargo/kessl-worker: minor
---

Every setting comes from its flag, then its variable `KESSL_<NAME>`, then the file `config.toml` in the folder of the vault, then its default, and `kessl settings` prints each one with the place it came from. The flag `--token-file` is now `--client-token-file` in `kessl` and `--bridge-token-file` in `kessl-bridge`.
