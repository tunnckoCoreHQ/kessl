# kessl

kessl is a post-quantum vault for passkeys and secrets, in the line of `pass` and passless. Each entry is one `age` file with post-quantum encryption, and the vault is a tree of plain folders and files, on a disk or in a storage with the S3 API. People host it themselves: a server holds the encrypted entries and answers requests over HTTP, and a bridge shows the computer a security key, so a browser can use the passkeys in the vault.

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Language | Rust, edition 2024, the stable toolchain of `rust-toolchain.toml` |
| Encryption | `age` 0.13 with post-quantum recipients |
| Storage | `object_store` 0.14: a local folder, or the S3 API with the cargo feature `s3` |
| HTTP server | `axum` 0.8 on `tokio`, on a Unix socket and, when the owner adds one, on a TCP address |
| Passkeys | `soft-fido2-ctap` 0.21 and `soft-fido2-transport` 0.21 |
| Protection of the server key | `systemd-creds --user`, with the TPM of the machine |
| Prompt for the PIN | A `pinentry` program |
| CI | Depot CI: `.depot/workflows/ci.yml` for a pull request and the merge queue, and `.depot/workflows/release.yml` for a push to `master` |
| Releases | Sampo 0.26 with changesets, `.sampo/config.toml`. A release is a GitHub release with binaries, and no crate goes to crates.io. See [development.md](development.md). |

## Architecture Style

A cargo workspace with the core library `kessl-core`, a server with a library and a binary, and a command-line client. The core library has three modules: the vault, the settings of the server, the bridge, and the client, and what the bridge and the client share to reach a server. The crate of the command-line client has the binary `kessl`, which runs the bridge as `kessl bridge`, and a library with the loop of the bridge. The target picks the startup of the server: the binary `kessl-server` on a Linux machine, and the Worker in its library for Cloudflare Workers on `wasm32-unknown-unknown`. The server is one process with one HTTP API. It answers on the socket of its vault, which only its user can open, and on a TCP address only when the owner adds one. Each client is a separate process that pairs with the server once, and then holds only the address of the server and its own client token. The access of the client says what that client token is good for: `full` for the client `kessl`, and `sign` for the bridge. A client on the machine of its server pairs itself over the socket, and a client on another machine pairs with a pairing URL. kessl wraps existing crates and has no cryptography of its own.

## Key Concepts

- **Vault**: the encrypted entries that a server holds. See [GLOSSARY.md](../GLOSSARY.md).
- **Vault name**: the name that tells one vault from the other vaults of the same machine, and that picks the default folders. See [GLOSSARY.md](../GLOSSARY.md).
- **Entry**: one item of the vault, in one encrypted file. See [GLOSSARY.md](../GLOSSARY.md).
- **Kind**: what the secret of an entry is, and what the server does with it. See [GLOSSARY.md](../GLOSSARY.md).
- **Slot**: the copy of the key of an entry for one key holder. See [GLOSSARY.md](../GLOSSARY.md).
- **Server key** and **recovery key**: the key pairs with a slot in every entry. Each server has its own server key. See [GLOSSARY.md](../GLOSSARY.md).
- **Recipient**: the public text of a key pair. A second server gets its slots through its recipient. See [GLOSSARY.md](../GLOSSARY.md).
- **Locked** and **unlocked**: the two states of a server. See [GLOSSARY.md](../GLOSSARY.md).
- **PIN**: the secret that the owner gives to unlock a server. See [GLOSSARY.md](../GLOSSARY.md).
- **Idle lock**: the lock that a server gives itself when its idle time is over. See [GLOSSARY.md](../GLOSSARY.md).
- **Prompt**: what a host shows to the owner to get the PIN, when a request needs an entry and the server is locked. See [GLOSSARY.md](../GLOSSARY.md).
- **Bridge**: the client that the computer sees as a security key. See [GLOSSARY.md](../GLOSSARY.md).
- **Socket**: the Unix socket where the server of a vault listens for the clients of its user. See [GLOSSARY.md](../GLOSSARY.md).
- **Pairing**, **pairing code**, and **pairing URL**: how a client gets its name, its access, and its client token from a server, once. See [GLOSSARY.md](../GLOSSARY.md).
- **Client token**: the secret of one paired client, whose access is `full` or `sign`. See [GLOSSARY.md](../GLOSSARY.md).
- **Service key** and **access**: the key pair that the owner makes for an agent, and what it gives. A request with a service key gets the entries with no owner there, also while the server is locked. See [GLOSSARY.md](../GLOSSARY.md).

## Entry Points

| Entry Point | File | Purpose |
|------------|------|---------|
| `kessl-server init` | `crates/kessl-server/src/main.rs` | Makes a vault, seals the server key, and prints the recovery key once |
| `kessl-server run` | `crates/kessl-server/src/main.rs` | Listens on the socket of the vault. With no vault, it makes one first and starts unlocked. With a vault, it starts locked, and it asks for the PIN with a pinentry program when a request needs an entry. An unlocked server locks itself after its idle time. |
| `kessl-server join` | `crates/kessl-server/src/main.rs` | Makes the server key of a second server, with no vault, and prints its recipient |
| `kessl-server add-server` | `crates/kessl-server/src/main.rs` | Gives the server key of another server a slot in every file of the vault |
| `kessl-server recover` | `crates/kessl-server/src/main.rs` | Takes the recovery key and gives this server a new server key and a new PIN. The other servers keep their slots, and the paired clients stay. |
| `kessl-server rotate` | `crates/kessl-server/src/main.rs` | Does what `recover` does, with the server key of this server and its PIN in place of the recovery key |
| `kessl-server pin` | `crates/kessl-server/src/main.rs` | Changes the PIN of the vault |
| `kessl-server copy` | `crates/kessl-server/src/main.rs` | Copies the files of the vault both ways between its storage and another storage |
| `kessl-server clients` | `crates/kessl-server/src/main.rs` | Lists, adds, and removes the paired clients of the vault, with no running server |
| The Worker | `crates/kessl-server/src/cloudflare.rs` | The server on Cloudflare Workers, built for `wasm32-unknown-unknown`: the fetch handler, the Durable Object `VaultServer`, and the route `POST /v1/init` that makes the first vault. See [workers.md](workers.md). |
| `kessl bridge` | `crates/kessl-cli/src/bridge_command.rs` | Runs the bridge: makes the security key on `/dev/uhid` and passes its requests to the server. It pairs itself over the socket, and `kessl bridge pair <url>` pairs it from another machine. The cargo feature `bridge` of `kessl-cli` gives the command on Linux. The feature is on by default. |
| `kessl` | `crates/kessl-cli/src/main.rs` | The command-line client: it asks a running server, and every command works in a pipe. It pairs itself over the socket, and `kessl pair <url>` pairs it from another machine. See [cli.md](cli.md). |
| HTTP API | `crates/kessl-server/src/api.rs` | The routes under `/v1` |
| `kessl_server` | `crates/kessl-server/src/lib.rs` | `Server`, `init`, `join`, `replace_server_key`, `Opener`, `open_server_key`, `seal_server_key`, `check_pin`, `Clients`, `ClientAccess`, `Via`, `KeyProtection`, `Clock`, `Prompt`, `Answer`, and the module `passkey` |
| `kessl_core::vault` | `crates/kessl-core/src/vault.rs` | `Vault`, `Copied`, `Entry`, `Secret`, `KeyPair`, `ServiceKey`, `Access`, `Storage`, `Recipe`, `generate`, and `replace_server_key` |
| `kessl_cli::bridge` | `crates/kessl-cli/src/bridge.rs` | `Server`, `Device`, `device_name`, `make_device`, and `run` |
| `kessl_core::settings` | `crates/kessl-core/src/settings.rs` | `Setting`, `Program`, `Value`, `Source`, `ConfigFile`, `Machine`, and `Environment`. See [settings.md](settings.md). |
| `kessl_core::client` | `crates/kessl-core/src/client.rs` | `Address`, `Pairing`, `pair`, `pair_here`, `pairing_file`, and `pairing_url`. It builds only for Unix. |
