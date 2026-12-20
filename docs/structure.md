---
updated: 2026-12-20
---

# Project Structure

> Last updated: 2026-12-20

The repo is one cargo workspace with seven crates in `crates/`. Each crate keeps its code in `src/` and its tests in `tests/`.

## Directory Tree

```
kessl/
├── Cargo.toml                  # The workspace: members, version, edition, license
├── rust-toolchain.toml         # The stable toolchain with clippy and rustfmt
├── flake.nix                   # The Nix flake: the two packages and the NixOS module
├── nix/                        # package.nix and module.nix of the flake
├── crates/
│   ├── kessl-vault/            # The vault: a library with no HTTP and no process calls
│   │   ├── src/
│   │   │   ├── lib.rs          # The public names of the crate
│   │   │   ├── vault.rs        # Entry, Vault: the layout, the file formats, the slots
│   │   │   ├── secret.rs       # Secret: one variant for each kind
│   │   │   ├── uses.rs         # The codes and the derived keys
│   │   │   ├── generator.rs    # Recipe and generate
│   │   │   ├── keys.rs         # KeyPair: a server key, a recovery key, or a service key
│   │   │   ├── service_keys.rs # ServiceKey, Access: the file of each service key
│   │   │   ├── storage.rs      # Storage and storage_from_url
│   │   │   ├── error.rs        # Error
│   │   │   └── utils.rs        # Bytes as base64 text in JSON
│   │   └── tests/              # deletes, entries, generator, keys, recipients, service_keys, storage, uses, vault, writers, and common/
│   ├── kessl-server/           # The server: a library and the binary kessl-server
│   │   ├── src/
│   │   │   ├── lib.rs          # The public names of the crate
│   │   │   ├── server.rs       # Server, init, the locked and unlocked state, the idle lock, the bearer of a request
│   │   │   ├── clock.rs        # The trait Clock
│   │   │   ├── api.rs          # The router, the handlers, the error codes
│   │   │   ├── passkey.rs      # SecurityKey, Passkey: the passkey logic
│   │   │   ├── session.rs      # One CTAP request against the vault
│   │   │   ├── protection.rs   # The trait KeyProtection
│   │   │   ├── prompt.rs       # The trait Prompt
│   │   │   ├── pinentry.rs     # Pinentry: the prompt of the binary, with a pinentry program
│   │   │   └── main.rs         # The commands, SystemdCreds, SystemClock, the idle timer, the listeners
│   │   └── tests/              # api, passkey, prompt, service_keys, chain, and machine (needs a TPM)
│   ├── kessl-bridge/           # The bridge: a library and the binary kessl-bridge
│   │   ├── src/
│   │   │   ├── lib.rs          # Device, Server, run: the loop over the CTAPHID packets
│   │   │   └── main.rs         # The settings, the address of the server, the bridge token file, the device
│   │   └── tests/              # bridge, and proxy
│   ├── kessl-client/           # What the clients share: a library
│   │   ├── src/
│   │   │   ├── lib.rs          # Address: the socket of a vault, or a TCP address
│   │   │   └── socket.rs       # The transport of ureq over a Unix socket
│   │   └── tests/              # socket
│   ├── kessl-settings/         # The settings: their names, and the order of the places that give a value
│   │   ├── src/
│   │   │   ├── lib.rs          # The public names of the crate
│   │   │   ├── setting.rs      # Setting, Program: the names, and the order of the places
│   │   │   ├── value.rs        # Value, Source: a value and the place that gave it
│   │   │   ├── file.rs         # ConfigFile: the keys and the values of config.toml
│   │   │   ├── machine.rs      # Machine, Environment: the settings of a program on a Linux machine
│   │   │   └── error.rs        # Error
│   │   └── tests/              # names, order, file, and machine
│   └── kessl-cli/              # The client: the binary kessl
│       ├── src/
│       │   ├── main.rs         # The commands, the name of an entry, the answers
│       │   ├── settings.rs     # The client token and the service key
│       │   ├── server.rs       # The calls to the HTTP API
│       │   └── failure.rs      # Failure and the exit codes
│       └── tests/              # cli: the binary kessl against a real kessl-server
├── docs/                       # This documentation, the ADRs in adr/, and the skill in skills/kessl/
├── skills -> docs/skills       # The link to the skills for agents
├── GLOSSARY.md                 # The terms
├── AGENTS.md                   # The rules for agents, and CLAUDE.md beside it
├── .depot/                     # Depot CI: workflows/ci.yml and workflows/release.yml, and the actions setup and nightly-version
├── .sampo/                     # Sampo: config.toml, and the changesets that wait for a release in changesets/
├── README.md
└── LICENSE                     # AGPL 3.0
```

## Key Files

| File | Role |
|------|------|
| `crates/kessl-vault/src/vault.rs` | The storage code. It knows no kind. |
| `crates/kessl-vault/src/secret.rs` | The kinds. A new kind adds a variant here. |
| `crates/kessl-vault/src/uses.rs` | What the vault does with a secret: `Vault::code` and `Vault::derive_key` |
| `crates/kessl-vault/src/service_keys.rs` | The service keys: the file that gives each one the server key |
| `crates/kessl-server/src/server.rs` | The state of the server, the mutex of the unlocked state, and the mutex of the prompt |
| `crates/kessl-server/src/api.rs` | The HTTP API |
| `crates/kessl-server/src/passkey.rs` | What a browser sees of the security key |
| `crates/kessl-server/src/session.rs` | The link between the passkey logic and the vault |
| `crates/kessl-server/src/main.rs` | The startup on a Linux machine |
| `crates/kessl-client/src/lib.rs` | Where a client finds a server, and how it reaches it |
| `crates/kessl-bridge/src/lib.rs` | The bridge |
| `crates/kessl-cli/src/main.rs` | The client |

## Module Boundaries

- `kessl-vault` → no other crate of the workspace. It has no HTTP, starts no process, and takes the current time from its caller.
- `kessl-server` → `kessl-vault`. Its library opens no socket, reads no file, no clock, no variable, and no terminal, and starts no process: the binary in `main.rs` does that, and it gives the PIN to the library as a value.
- The binary of `kessl-server` → `kessl-settings`, for its settings. The library does not use it.
- The tests of `kessl-server` → `kessl-bridge` and `kessl-client`. The test of the whole chain in `tests/chain.rs` runs the loop of the bridge, and the tests reach the binary over the socket of its vault. No code in `src/` uses the two crates.
- `kessl-server/src/passkey.rs` → `soft-fido2-ctap` only. It has no vault, no HTTP, and no `async`, and it takes the time of each request from its caller. The module `session.rs` joins it to the vault.
- `kessl-settings` → no other crate of the workspace. Its names and its order read no file and no variable of a process. Only the module `machine.rs` does that, and it builds only for Unix.
- `kessl-client` → `kessl-settings`, for the address of the server. It has the `ureq` agent for that address, and it knows no route of the HTTP API.
- `kessl-bridge` → `kessl-settings` for its settings, and `kessl-client` for the address of the server. It talks to the server only over `POST /v1/ctap`.
- `kessl-cli` → `kessl-settings` for its settings, and `kessl-client` for the address of the server. It talks to the server only over the HTTP API, and its tests run the binary `kessl-server`.

## Changes Log

- 2026-12-20: First version.
- 2026-12-20: Added the crate `kessl-cli`, the skill, and the link `skills`.
- 2026-12-20: Added the test of the whole chain, `chain`, and the test dependency of `kessl-server` on `kessl-bridge`.
- 2026-12-20: Added the test `proxy` of the bridge.
- 2026-12-20: The bridge reads the bridge token file.
- 2026-12-20: Added `clock.rs`: the server library takes the time from its host.
- 2026-12-20: The library of `kessl-server` takes the PIN as a value.
- 2026-12-20: Added the idle lock to `server.rs` and the idle timer to `main.rs`.
- 2026-12-20: Added `.sampo/` and the action `nightly-version`.
- 2026-12-20: Added the test `recipients` of the vault.
- 2026-12-20: Added `prompt.rs`, `pinentry.rs`, and the test `prompt` of the server.
- 2026-12-20: Added the crate `kessl-settings`, which the three binaries use.
- 2026-12-20: Added `service_keys.rs` in the vault crate, and the tests `service_keys` of the vault and of the server.
- 2026-12-20: Added the workflow `release.yml`.
- 2026-12-20: Added the crate `kessl-client`, which the bridge and the client use to reach a server.
