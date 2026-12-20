---
cargo/kessl-cli: minor
cargo/kessl-core: minor
cargo/kessl-fido: minor
cargo/kessl-server: minor
---

Each new service key needs the PIN of the owner, also on an unlocked server: the server asks in its pinentry program, and a server with no prompt takes the PIN that `kessl service-key add` asks for in its terminal.
