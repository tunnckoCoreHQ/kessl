---
cargo/kessl-cli: patch
cargo/kessl-core: patch
cargo/kessl-fido: patch
cargo/kessl-server: patch
---

The server refuses a `totp` or `hotp` secret that cannot give a code when it stores it, a `hotp` entry gives no code once its counter is at the end of 64 bits instead of starting again at 0, and a derived key has from 1 to 8160 bytes.
