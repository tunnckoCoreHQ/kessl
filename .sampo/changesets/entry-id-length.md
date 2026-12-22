---
cargo/kessl-cli: patch
cargo/kessl-core: patch
cargo/kessl-fido: patch
cargo/kessl-server: patch
---

Every new entry has an id of 32 bytes, so the file names of a copied vault no longer show which of the new entries are passkeys. Old entries keep their ids.
