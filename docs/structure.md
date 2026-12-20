# Project Structure

The repo is one cargo workspace with seven crates in `crates/`. Each crate keeps its code in `src/` and its tests in `tests/`.

## Directory Tree

```
kessl/
├── Cargo.toml                  # The workspace: members, version, edition, license
├── rust-toolchain.toml         # The stable toolchain with clippy and rustfmt
├── flake.nix                   # The Nix flake: the two packages and the NixOS module
├── nix/                        # package.nix and module.nix of the flake
├── contrib/systemd/            # The systemd user units of the server and the bridge, for Linux with no Nix
├── crates/
│   ├── kessl-vault/            # The vault: a library with no HTTP and no process calls
│   │   ├── src/
│   │   │   ├── lib.rs          # The public names of the crate
│   │   │   ├── vault.rs        # Entry, Vault: the layout, the file formats, the slots, replace_server_key
│   │   │   ├── vault/copy.rs   # Vault::copy_with: the copy between two storages
│   │   │   ├── secret.rs       # Secret: one variant for each kind
│   │   │   ├── uses.rs         # The codes and the derived keys
│   │   │   ├── generator.rs    # Recipe and generate
│   │   │   ├── keys.rs         # KeyPair: a server key, a recovery key, or a service key
│   │   │   ├── service_keys.rs # ServiceKey, Access: the file of each service key
│   │   │   ├── storage.rs      # Storage and storage_from_url
│   │   │   ├── error.rs        # Error
│   │   │   └── utils.rs        # Bytes as base64 text in JSON
│   │   └── tests/              # copy, deletes, entries, generator, keys, recipients, service_keys, storage, uses, vault, writers, and common/
│   ├── kessl-server/           # The server: a library and the binary kessl-server
│   │   ├── src/
│   │   │   ├── lib.rs          # The public names of the crate
│   │   │   ├── server.rs       # Server, init, replace_server_key, the locked and unlocked state, the idle lock, the bearer of a request
│   │   │   ├── clock.rs        # The trait Clock
│   │   │   ├── api.rs          # The router, the handlers, the error codes
│   │   │   ├── clients.rs      # Clients: the paired clients in the storage, the pairing codes
│   │   │   ├── passkey.rs      # SecurityKey, Passkey: the passkey logic
│   │   │   ├── session.rs      # One CTAP request against the vault
│   │   │   ├── protection.rs   # The trait KeyProtection
│   │   │   ├── prompt.rs       # The trait Prompt
│   │   │   ├── pinentry.rs     # Pinentry: the prompt of the binary, with a pinentry program
│   │   │   └── main.rs         # The commands, SystemdCreds, SystemClock, the idle timer, the listeners
│   │   └── tests/              # api, clients, passkey, prompt, service_keys, chain, and machine (needs a TPM)
│   ├── kessl-bridge/           # The bridge: a library and the binary kessl-bridge
│   │   ├── src/
│   │   │   ├── lib.rs          # Device, Server, run: the loop over the CTAPHID packets
│   │   │   └── main.rs         # The settings, the command pair, the pairing, the address of the server, the device
│   │   └── tests/              # bridge, and proxy
│   ├── kessl-client/           # What the clients share: a library
│   │   ├── src/
│   │   │   ├── lib.rs          # Address: the socket of a vault, or a TCP address
│   │   │   ├── pairing.rs      # Pairing, pair, pair_here: the pairing that a client keeps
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
│       │   ├── main.rs         # The commands, the name of an entry and of a client, the answers
│       │   ├── settings.rs     # The client token, its pairing over the socket, and the service key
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
- `kessl-server` → `kessl-vault`. Its library opens no socket, reads no file, no clock, no variable, and no terminal, and starts no process: the binary in `main.rs` does that, and it gives the PIN and the keys to the library as values.
- The binary of `kessl-server` → `kessl-settings`, for its settings. The library does not use it.
- The tests of `kessl-server` → `kessl-bridge` and `kessl-client`. The test of the whole chain in `tests/chain.rs` runs the loop of the bridge, and the tests reach the binary over the socket of its vault. No code in `src/` uses the two crates.
- `kessl-server/src/passkey.rs` → `soft-fido2-ctap` only. It has no vault, no HTTP, and no `async`, and it takes the time of each request from its caller. The module `session.rs` joins it to the vault.
- `kessl-settings` → no other crate of the workspace. Its names and its order read no file and no variable of a process. Only the module `machine.rs` does that, and it builds only for Unix.
- `kessl-client` → `kessl-settings`, for the address of the server. It has the `ureq` agent for that address, and it knows one route of the HTTP API: `POST /v1/pair`. It reads and writes only the pairing file of a client.
- `kessl-bridge` → `kessl-settings` for its settings, and `kessl-client` for the address of the server. It talks to the server only over `POST /v1/pair` and `POST /v1/ctap`.
- `kessl-cli` → `kessl-settings` for its settings, and `kessl-client` for the address of the server. It talks to the server only over the HTTP API, and its tests run the binary `kessl-server`.
