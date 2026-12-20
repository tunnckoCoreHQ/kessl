---
cargo/kessl-bridge: minor
cargo/kessl-cli: minor
cargo/kessl-client: minor
cargo/kessl-server: minor
cargo/kessl-settings: minor
cargo/kessl-vault: minor
cargo/kessl-worker: minor
---

Every client pairs with its server once and keeps its own client token. On the machine of the server, `kessl` and the bridge pair themselves over the socket. From another machine, `kessl pair <url>` and `kessl-bridge pair <url>` pair with a pairing URL that works once, for ten minutes, and a Worker gives the first one when it makes its vault. The commands `kessl clients` and `kessl-server clients` list, add, and remove the clients, and a removed client stops working at once. The files `client.token` and `bridge.token` are gone.
