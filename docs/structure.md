---
updated: 2026-12-20
---

# Project Structure

> Last updated: 2026-12-20

The repo is one cargo workspace with four crates in `crates/`. Each crate keeps its code in `src/` and its tests in `tests/`.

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
│   │   │   ├── keys.rs         # KeyPair: a server key or a recovery key
│   │   │   ├── storage.rs      # Storage and storage_from_url
│   │   │   ├── error.rs        # Error
│   │   │   └── utils.rs        # Bytes as base64 text in JSON
│   │   └── tests/              # entries, generator, keys, storage, uses, vault, and common/
│   ├── kessl-server/           # The server: a library and the binary kessl-server
│   │   ├── src/
│   │   │   ├── lib.rs          # The public names of the crate
│   │   │   ├── server.rs       # Server, init, the locked and unlocked state, the idle lock
│   │   │   ├── clock.rs        # The trait Clock
│   │   │   ├── api.rs          # The router, the handlers, the error codes
│   │   │   ├── passkey/
│   │   │   │   ├── mod.rs      # The kind passkey: one CTAP request against the vault, the rules of its entries
│   │   │   │   └── ctap.rs     # SecurityKey, Passkey: the passkey logic
│   │   │   ├── protection.rs   # The trait KeyProtection
│   │   │   └── main.rs         # The commands init and run, SystemdCreds, SystemClock, the idle timer
│   │   └── tests/              # api, passkey, chain, and machine (needs a TPM)
│   ├── kessl-bridge/           # The bridge: a library and the binary kessl-bridge
│   │   ├── src/
│   │   │   ├── lib.rs          # Device, Server, run: the loop over the CTAPHID packets
│   │   │   └── main.rs         # The flags, the address file, the bridge token file, the device
│   │   └── tests/              # bridge, and proxy
│   └── kessl-cli/              # The client: the binary kessl
│       ├── src/
│       │   ├── main.rs         # The commands, the name of an entry, the answers
│       │   ├── settings.rs     # Which vault, which server, which client token
│       │   ├── server.rs       # The calls to the HTTP API
│       │   └── failure.rs      # Failure and the exit codes
│       └── tests/              # cli: the binary kessl against a real kessl-server
├── docs/                       # This documentation, the ADRs in adr/, and the skill in skills/kessl/
├── skills -> docs/skills       # The link to the skills for agents
├── GLOSSARY.md                 # The terms
├── AGENTS.md                   # The rules for agents, and CLAUDE.md beside it
├── .depot/                     # Depot CI: workflows/ci.yml and actions/setup/action.yml
├── README.md
└── LICENSE                     # AGPL 3.0
```

## Key Files

| File | Role |
|------|------|
| `crates/kessl-vault/src/vault.rs` | The storage code. It knows no kind. |
| `crates/kessl-vault/src/secret.rs` | The kinds. A new kind adds a variant here. |
| `crates/kessl-vault/src/uses.rs` | What the vault does with a secret: `Vault::code` and `Vault::derive_key` |
| `crates/kessl-server/src/server.rs` | The state of the server and its one mutex |
| `crates/kessl-server/src/api.rs` | The HTTP API |
| `crates/kessl-server/src/passkey/mod.rs` | The kind `passkey`: the link between the passkey logic and the vault, and the rules of the entries of the kind |
| `crates/kessl-server/src/passkey/ctap.rs` | What a browser sees of the security key |
| `crates/kessl-server/src/main.rs` | The startup on a Linux machine |
| `crates/kessl-bridge/src/lib.rs` | The bridge |
| `crates/kessl-cli/src/main.rs` | The client |

## Module Boundaries

- `kessl-vault` → no other crate of the workspace. It has no HTTP, starts no process, and takes the current time from its caller.
- `kessl-server` → `kessl-vault`. Its library opens no socket, reads no file, no clock, no variable, and no terminal, and starts no process: the binary in `main.rs` does that, and it gives the PIN to the library as a value.
- The tests of `kessl-server` → `kessl-bridge`, for the test of the whole chain in `tests/chain.rs`. No code in `src/` uses the bridge.
- `kessl-server/src/passkey/ctap.rs` → `soft-fido2-ctap` only. It has no vault, no HTTP, and no `async`, and it takes the time of each request from its caller. The module `passkey/mod.rs` joins it to the vault, and no other module uses it.
- `kessl-server/src/passkey/mod.rs` → `passkey/ctap.rs` and `kessl-vault`. It is the only module of the server that names a credential. The router calls its `SecurityKey::answer`, `entry_id`, `check_entry`, and `in_place_of_secret`.
- `kessl-bridge` → no other crate of the workspace. It talks to the server only over `POST /v1/ctap`.
- `kessl-cli` → no other crate of the workspace. It talks to the server only over the HTTP API, and its tests run the binary `kessl-server`.

## Changes Log

- 2026-12-20: First version.
- 2026-12-20: Added the crate `kessl-cli`, the skill, and the link `skills`.
- 2026-12-20: Added the test of the whole chain, `chain`, and the test dependency of `kessl-server` on `kessl-bridge`.
- 2026-12-20: Added the test `proxy` of the bridge.
- 2026-12-20: The bridge reads the bridge token file.
- 2026-12-20: Added `clock.rs`: the server library takes the time from its host.
- 2026-12-20: The library of `kessl-server` takes the PIN as a value.
- 2026-12-20: Added the idle lock to `server.rs` and the idle timer to `main.rs`.
- 2026-12-20: The folder `passkey/` holds `mod.rs` and `ctap.rs`, in place of `passkey.rs` and `session.rs`.
