# Overview

kessl is a post-quantum vault for passkeys and secrets, in the line of `pass` and passless. This page covers the purpose, the stack, the key concepts, and the entry points.

Each entry is one `age` file with post-quantum encryption, and the vault is a tree of plain folders and files, on a disk or in a storage with the S3 API. People host it themselves: a server holds the encrypted entries and answers requests over HTTP, and a bridge shows the computer a security key, so a browser can use the passkeys in the vault.

## Tech stack

kessl is written in Rust and wraps existing crates for the encryption, the storage, HTTP, and passkeys. It has no cryptography of its own.

| Layer | Technology |
|-------|-----------|
| Language | Rust, edition 2024, the stable toolchain of [[rust-toolchain.toml]] |
| Encryption | `age` 0.13 with post-quantum recipients |
| Storage | `object_store` 0.14: a local folder, or the S3 API with the cargo feature `s3`. On Cloudflare Workers, an R2 bucket. |
| HTTP server | `axum` 0.8 on `tokio`, on a Unix socket and, when the owner adds one, on a TCP address |
| Passkeys | `soft-fido2-ctap` 0.21 and `soft-fido2-transport` 0.21 |
| Protection of the server key | `systemd-creds --user`, with the TPM of the machine. On Cloudflare Workers, a secret of the Worker. |
| Prompt for the PIN | A `pinentry` program |
| Knowledge base | lat.md, checked with `lat-core check` from [[package.json]] |
| CI | Depot CI: [[.depot/workflows/ci.yml]] for a pull request and the merge queue, and [[.depot/workflows/release.yml]] for a push to `master` |
| Releases | Sampo 0.26 with changesets, [[.sampo/config.toml]]. A release is a GitHub release with binaries, and no crate goes to crates.io. See [[development#Release]]. |

## Architecture style

A cargo workspace of three crates: `kessl-core`, `kessl-server`, and `kessl-cli`. The server is one process with one HTTP API, and each client is a separate process that pairs with it once.

- **kessl-core** is the core library, with three modules: `vault`, the settings of every program in `settings`, and what the bridge and the client share to reach a server in `client`. See [[0023-one-core-crate-holds-the-vault-the-settings-and-the-client]].
- **kessl-server** is the server: a library with the router and the state, and two startups. The target picks the one that builds: the binary `kessl-server` on a Linux machine, and the Worker in the library on `wasm32-unknown-unknown`. See [[0022-the-worker-is-the-server-crate-built-for-webassembly]].
- **kessl-cli** is the command-line client: the binary `kessl`, which also runs the bridge as `kessl bridge`, and a library with the loop of the bridge. See [[0021-the-bridge-is-a-command-of-the-binary-kessl]].

The server answers on the socket of its vault, which only its user can open, and on a TCP address only when the owner adds one. Each client pairs with the server once, and then holds only the address of the server and its own client token. The access of the client says what that client token is good for: `full` for the client `kessl`, and `sign` for the bridge. A client on the machine of its server pairs itself over the socket, and a client on another machine pairs with a pairing URL.

The server library takes everything that touches the machine as a value from its host: the storage, the key protection, the clock, and the prompt. So the same router runs in the Linux binary and in the Worker. See [[architecture#Component map]].

## Key concepts

The root `GLOSSARY.md` owns the definition of each term. This list names the terms that the rest of the vault uses most.

- **Vault**: the encrypted entries that a server holds.
- **Vault name**: the name that tells one vault from the other vaults of the same machine, and that picks the default folders.
- **Entry**: one item of the vault, in one encrypted file.
- **Kind**: what the secret of an entry is, and what the server does with it.
- **Slot**: the copy of the key of an entry for one key holder.
- **Server key** and **recovery key**: the key pairs with a slot in every entry. Each server has its own server key.
- **Recipient**: the public text of a key pair. A second server gets its slots through its recipient.
- **Locked** and **unlocked**: the two states of a server.
- **PIN**: the secret that the owner gives to unlock a server and to confirm each new service key.
- **Idle lock**: the lock that a server gives itself when its idle time is over.
- **Prompt**: what a host shows to the owner to get the PIN: when a request needs an entry and the server is locked, and for each new service key.
- **Bridge**: the client that the computer sees as a security key.
- **Socket**: the Unix socket where the server of a vault listens for the clients of its user.
- **Pairing**, **pairing code**, and **pairing URL**: how a client gets its name, its access, and its client token from a server, once.
- **Client token**: the secret of one paired client, whose access is `full` or `sign`.
- **Service key** and **access**: the key pair that an agent asks for and the owner confirms with the PIN, and what it gives. A request with a service key gets the entries with no owner there, also while the server is locked.

## Entry points

Each binary has one file where reading starts, and each library module has its public names in its own root file.

| Entry point | File | Purpose |
|------------|------|---------|
| `kessl-server` | [[crates/kessl-server/src/main.rs]] | The commands `init`, `run`, `join`, `add-server`, `recover`, `rotate`, `pin`, `copy`, and `clients`. The page [[architecture#The server on a machine]] gives each one. |
| The Worker | [[crates/kessl-server/src/cloudflare.rs]] | The server on Cloudflare Workers, built only for `wasm32-unknown-unknown`. The page [[docs/workers.md]] says how to deploy it. |
| `kessl` | [[crates/kessl-cli/src/main.rs]] | The command-line client: it asks a running server, and every command works in a pipe. The page [[docs/cli.md]] gives its contract. |
| `kessl bridge` | [[crates/kessl-cli/src/bridge_command.rs]] | Makes the security key on `/dev/uhid` and passes its requests to the server. It pairs itself over the socket, and `kessl bridge pair <url>` pairs it from another machine. The cargo feature `bridge` of `kessl-cli` gives it on Linux, and the feature is on by default. |
| HTTP API | [[crates/kessl-server/src/api.rs]] | The routes under `/v1`. The page [[docs/api.md]] gives each one. |
| `kessl_server` | [[crates/kessl-server/src/lib.rs]] | `Server`, `init`, `join`, `replace_server_key`, `Opener`, `open_server_key`, `seal_server_key`, `check_pin`, `Clients`, `ClientAccess`, `Via`, `KeyProtection`, `Clock`, `Prompt`, `Reason`, `Answer`, and the module `passkey` |
| `kessl_core::vault` | [[crates/kessl-core/src/vault.rs]] | `Vault`, `Copied`, `Entry`, `Secret`, `KeyPair`, `ServiceKey`, `Access`, `Storage`, `Recipe`, `generate`, and `replace_server_key` |
| `kessl_core::settings` | [[crates/kessl-core/src/settings.rs]] | `Setting`, `Program`, `Value`, `Source`, `ConfigFile`, `Machine`, and `Environment`. The page [[docs/settings.md]] gives the settings. |
| `kessl_core::client` | [[crates/kessl-core/src/client.rs]] | `Address`, `Pairing`, `pair`, `pair_here`, `pairing_file`, and `pairing_url`. It builds only for Unix. |
| `kessl_cli::bridge` | [[crates/kessl-cli/src/bridge.rs]] | `Server`, `Device`, `device_name`, `make_device`, and `run` |
