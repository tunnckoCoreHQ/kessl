# Structure

The repo is one cargo workspace with four crates in `crates/`. This page covers the directory tree, the key files, and what each module owns.

Each crate keeps its code in `src/` and its tests in `tests/`. This vault is in `lat.md/`, and the documents for users are in `docs/`.

## Directory tree

The tree shows each folder and file that a contributor needs to know, with what it holds.

```
kessl/
├── Cargo.toml                  # The workspace: members, version, edition, license
├── rust-toolchain.toml         # The stable toolchain with clippy and rustfmt
├── package.json                # The check of this vault: `pnpm lat` runs `lat-core check`
├── pnpm-lock.yaml
├── flake.nix                   # The Nix flake: the package kessl and the NixOS module
├── nix/                        # package.nix and module.nix of the flake
├── contrib/systemd/            # The systemd user units of the server and the bridge, for Linux with no Nix
├── crates/
│   ├── kessl-core/             # The core library: the vault, the settings, and what the clients share
│   │   ├── src/
│   │   │   ├── lib.rs          # The modules vault, settings, and client
│   │   │   ├── vault.rs        # The module vault and its public names: no HTTP and no process calls
│   │   │   ├── vault/
│   │   │   │   ├── layout.rs       # Entry, Vault: the layout, the file formats, the slots, replace_server_key
│   │   │   │   ├── layout/copy.rs  # Vault::copy_with: the copy between two storages
│   │   │   │   ├── secret.rs       # Secret: one variant for each kind
│   │   │   │   ├── uses.rs         # The codes and the derived keys
│   │   │   │   ├── generator.rs    # Recipe and generate
│   │   │   │   ├── keys.rs         # KeyPair: a server key, a recovery key, or a service key
│   │   │   │   ├── service_keys.rs # ServiceKey, Access: the file of each service key
│   │   │   │   ├── storage.rs      # Storage and storage_from_url
│   │   │   │   ├── error.rs        # Error
│   │   │   │   └── utils.rs        # Bytes as base64 text in JSON
│   │   │   ├── settings.rs     # The module settings and its public names
│   │   │   ├── settings/
│   │   │   │   ├── setting.rs      # Setting, Program: the names, and the order of the places
│   │   │   │   ├── value.rs        # Value, Source: a value and the place that gave it
│   │   │   │   ├── file.rs         # ConfigFile: the keys and the values of config.toml
│   │   │   │   ├── machine.rs      # Machine, Environment: the settings of a program on a Linux machine
│   │   │   │   └── error.rs        # Error
│   │   │   ├── client.rs       # The module client, only for Unix. Address: the socket of a vault, or a TCP address
│   │   │   └── client/
│   │   │       ├── pairing.rs      # Pairing, pair, pair_here: the pairing that a client keeps
│   │   │       └── socket.rs       # The transport of ureq over a Unix socket
│   │   └── tests/              # One folder for each module, and each folder is one test binary with its main.rs
│   │       ├── vault/          # copy, deletes, entries, generator, keys, recipients, service_keys, storage, uses, vault, writers, and common/
│   │       ├── settings/       # names, order, file, and machine
│   │       └── client/         # socket
│   ├── kessl-fido/             # The code on soft-fido2, under the AGPL 3.0, with its own LICENSE
│   │   ├── src/
│   │   │   ├── lib.rs          # The module passkey with the cargo feature passkey, and bridge with the cargo feature bridge
│   │   │   ├── passkey.rs      # SecurityKey, Passkey: the passkey logic, on soft-fido2-ctap
│   │   │   └── bridge.rs       # Device, Server, run: the loop of the bridge over the CTAPHID packets, on soft-fido2-transport
│   │   └── tests/              # passkey, bridge (one needs /dev/uhid), and bridge_proxy
│   ├── kessl-server/           # The server: a library with the pieces of a Linux machine and the Worker, and no command line
│   │   ├── src/
│   │   │   ├── lib.rs          # The public names of the crate
│   │   │   ├── server.rs       # Server, init, replace_server_key, the locked and unlocked state, the idle lock, the bearer of a request
│   │   │   ├── clock.rs        # The trait Clock
│   │   │   ├── api.rs          # The router, the handlers, the error codes
│   │   │   ├── clients.rs      # Clients: the paired clients in the storage, the pairing codes
│   │   │   ├── session.rs      # One CTAP request against the vault, with the cargo feature passkey
│   │   │   ├── protection.rs   # The trait KeyProtection
│   │   │   ├── prompt.rs       # The trait Prompt and its Reason
│   │   │   ├── machine.rs      # The pieces of a Linux machine: SystemdCreds, SystemClock, the socket of the vault, the listeners
│   │   │   ├── pinentry.rs     # Pinentry: the prompt of a Linux machine, with a pinentry program
│   │   │   ├── cloudflare.rs   # The Worker, only on wasm32: VaultServer, WorkerSecret, WorkerClock, POST /v1/init
│   │   │   └── cloudflare/storage.rs # R2Storage: the R2 bucket of the Worker as a storage
│   │   ├── tests/              # api, clients, prompt, service_keys, and worker (needs wrangler)
│   │   └── wrangler.toml       # The Worker, its R2 bucket, and its Durable Object
│   └── kessl-cli/              # The CLI: the binary kessl, which runs kessl server and kessl bridge behind cargo features
│       ├── src/
│       │   ├── main.rs         # The commands, the name of an entry and of a client, the answers
│       │   ├── server_command.rs # The command kessl server: init, run, join, add-server, recover, rotate, pin, copy, clients
│       │   ├── bridge_command.rs # The command kessl bridge: the settings, the command pair, the pairing, the address of the server, the device
│       │   ├── settings.rs     # The client token, its pairing over the socket, and the service key
│       │   ├── server.rs       # The calls to the HTTP API
│       │   └── failure.rs      # Failure and the exit codes
│       └── tests/              # cli: the binary kessl against a real kessl server. machine: kessl server (one needs a TPM). bridge: kessl bridge. chain: the whole chain
├── lat.md/                     # This vault: the knowledge base, and the decisions in adr/
├── docs/                       # The documents for users, and the skill in skills/kessl/
├── skills -> docs/skills       # The link to the skills for agents
├── GLOSSARY.md                 # The terms
├── AGENTS.md                   # The rules for agents, and CLAUDE.md beside it
├── .depot/                     # Depot CI: workflows/ci.yml and workflows/release.yml, and the actions setup and nightly-version
├── .sampo/                     # Sampo: config.toml, and the changesets that wait for a release in changesets/
├── README.md
└── LICENSE                     # Apache License 2.0, for every crate but kessl-fido
```

## Key files

Most changes start in one of these files. Each one owns one part of the behavior.

| File | Role |
|------|------|
| [[crates/kessl-core/src/vault/layout.rs]] | The storage code. It knows no kind. |
| [[crates/kessl-core/src/vault/secret.rs]] | The kinds. A new kind adds a variant here. |
| [[crates/kessl-core/src/vault/uses.rs]] | What the vault does with a secret: `Vault::code` and `Vault::derive_key` |
| [[crates/kessl-core/src/vault/service_keys.rs]] | The service keys: the file that gives each one the server key |
| [[crates/kessl-server/src/server.rs]] | The state of the server, the mutex of the unlocked state, and the mutex of the prompt |
| [[crates/kessl-server/src/api.rs]] | The HTTP API |
| [[crates/kessl-fido/src/passkey.rs]] | What a browser sees of the security key |
| [[crates/kessl-server/src/session.rs]] | The link between the passkey logic and the vault |
| [[crates/kessl-server/src/machine.rs]] | The pieces of the server on a Linux machine |
| [[crates/kessl-cli/src/server_command.rs]] | The commands of the server on a Linux machine |
| [[crates/kessl-server/src/cloudflare.rs]] | The startup on Cloudflare Workers, built only for `wasm32-unknown-unknown` |
| [[crates/kessl-core/src/client.rs]] | Where a client finds a server, and how it reaches it |
| [[crates/kessl-fido/src/bridge.rs]] | The bridge |
| [[crates/kessl-cli/src/main.rs]] | The CLI |

## Module boundaries

Each crate and each module depends only on the ones named below. The vault and the server library touch no machine, so the same code runs on a Linux machine and in the Worker.

- `kessl-core` → no other crate of the workspace. Cargo does not check the boundaries between its modules: their `use` lines keep them. See [[0023-one-core-crate-holds-the-vault-the-settings-and-the-client]].
- The module `vault` of `kessl-core` → no other module of the crate. It has no HTTP, starts no process, and takes the current time from its caller.
- The module `settings` of `kessl-core` → no other module of the crate. Its names and its order read no file and no variable of a process. Only its file `machine.rs` does that, and it builds only for Unix.
- The module `client` of `kessl-core` → the module `settings`, for the address of the server. It builds only for Unix. It has the `ureq` agent for that address, and it knows one route of the HTTP API: `POST /v1/pair`. It reads and writes only the pairing file of a client.
- `kessl-fido` → `soft-fido2` and, for its module `bridge`, the module `client` of `kessl-core`. It is the only crate whose library uses `soft-fido2`, and the only one under the AGPL 3.0. See [[0026-only-the-code-on-soft-fido2-is-under-the-agpl]].
- The module `passkey` of `kessl-fido` → `soft-fido2-ctap` only. It has no vault, no HTTP, and no `async`, and it takes the time of each request from its caller. The module `session.rs` of `kessl-server` joins it to the vault.
- The module `bridge` of `kessl-fido` → `soft-fido2-transport`, and the module `client` of `kessl-core` for the address of the server. It knows one route of the HTTP API: `POST /v1/ctap`.
- `kessl-server` → `kessl-core`, and `kessl-fido` with its cargo feature `passkey`, which is off by default. Its library uses only the module `vault` of `kessl-core`. Outside the modules `machine`, `pinentry`, and `cloudflare`, the library opens no socket, reads no file, no clock, no variable, and no terminal, and starts no process. Its host gives the PIN and the keys to the library as values.
- The modules `machine` and `pinentry` of `kessl-server` are the pieces of a Linux machine: the key protection, the clock, the prompt, the socket of the vault, and the listeners. They build for every target but `wasm32`, and the command `kessl server` uses them. See [[0025-the-server-crate-is-a-library-and-kessl-server-runs-it]].
- The module `cloudflare` of `kessl-server` is the startup of the Worker inside the library. It builds only for `wasm32-unknown-unknown`, it reads the clock of JavaScript and the secrets of the Worker, and no other module uses it. See [[0022-the-worker-is-the-server-crate-built-for-webassembly]].
- The tests of `kessl-server` run the router in process. No code in `src/` uses the bridge or the module `client`.
- `kessl-cli` → `kessl-core`: the module `settings` for its settings, and the module `client` for the address of the server. The client talks to the server only over the HTTP API, and the bridge only over `POST /v1/pair` and `POST /v1/ctap`.
- The cargo features of `kessl-cli` are off by default. The feature `server` gives the module `server_command` and the command `kessl server`, with the library of `kessl-server`, and the feature `passkey` adds the passkey logic to that server. On Linux, the feature `bridge` gives the module `bridge_command` and the command `kessl bridge`, with the module `bridge` of `kessl-fido`. A build with none of them is a client alone. See [[0021-the-bridge-is-a-command-of-the-binary-kessl]] and [[0026-only-the-code-on-soft-fido2-is-under-the-agpl]].
- The tests of `kessl-cli` run the binary `kessl`, and each one names the features that it needs. The tests of `kessl server` reach it over the socket of its vault, and the test of the whole chain in `tests/chain.rs` runs it with the loop of the bridge from `kessl-fido`.
