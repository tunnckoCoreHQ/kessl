---
cargo/kessl-bridge: minor
cargo/kessl-client: minor
cargo/kessl-cli: minor
cargo/kessl-server: minor
cargo/kessl-settings: minor
cargo/kessl-vault: minor
cargo/kessl-worker: minor
---

The command `kessl-server copy <url>` copies the files of the vault both ways between the storage of its server and another storage. Of two files of one entry, the later one wins, and a delete mark wins over an older entry.
