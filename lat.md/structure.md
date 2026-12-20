# Structure

The repo is one cargo workspace with three crates in `crates/`. This page covers the directory tree, the key files, and what each module owns.

Each crate keeps its code in `src/` and its tests in `tests/`. This vault is in `lat.md/`, and the documents for users are in `docs/`.

## Directory tree

The tree shows each folder and file that a contributor needs to know, with what it holds.

```
kessl/
├── Cargo.toml                  # The workspace: members, version, edition, license
├── rust-toolchain.toml         # The stable toolchain with clippy and rustfmt
├── package.json                # The check of this vault: `pnpm lat` runs `lat-core check`
├── pnpm-lock.yaml
├── flake.nix                   # The Nix flake: the two packages and the NixOS module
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
│   ├── kessl-server/           # The server: a library that holds the Worker, and the binary kessl-server
│   │   ├── src/
│   │   │   ├── lib.rs          # The public names of the crate
│   │   │   ├── server.rs       # Server, init, replace_server_key, the locked and unlocked state, the idle lock, the bearer of a request
│   │   │   ├── clock.rs        # The trait Clock
│   │   │   ├── api.rs          # The router, the handlers, the error codes
│   │   │   ├── clients.rs      # Clients: the paired clients in the storage, the pairing codes
│   │   │   ├── passkey.rs      # SecurityKey, Passkey: the passkey logic
│   │   │   ├── session.rs      # One CTAP request against the vault
│   │   │   ├── protection.rs   # The trait KeyProtection
│   │   │   ├── prompt.rs       # The trait Prompt and its Reason
│   │   │   ├── pinentry.rs     # Pinentry: the prompt of the binary, with a pinentry program
│   │   │   ├── main.rs         # The commands, SystemdCreds, SystemClock, the idle timer, the listeners
│   │   │   ├── cloudflare.rs   # The Worker, only on wasm32: VaultServer, WorkerSecret, WorkerClock, POST /v1/init
│   │   │   └── cloudflare/storage.rs # R2Storage: the R2 bucket of the Worker as a storage
│   │   ├── tests/              # api, clients, passkey, prompt, service_keys, chain, machine (needs a TPM), and worker (needs wrangler)
│   │   └── wrangler.toml       # The Worker, its R2 bucket, and its Durable Object
│   └── kessl-cli/              # The client: the binary kessl, which runs the bridge as kessl bridge, and the library of the bridge
│       ├── src/
│       │   ├── lib.rs          # The library: the module bridge, with the cargo feature bridge
│       │   ├── bridge.rs       # Device, Server, run: the loop over the CTAPHID packets
│       │   ├── main.rs         # The commands, the name of an entry and of a client, the answers
│       │   ├── bridge_command.rs # The command kessl bridge: the settings, the command pair, the pairing, the address of the server, the device
│       │   ├── settings.rs     # The client token, its pairing over the socket, and the service key
│       │   ├── server.rs       # The calls to the HTTP API
│       │   └── failure.rs      # Failure and the exit codes
│       └── tests/              # cli: the binary kessl against a real kessl-server. bridge and bridge_proxy: the bridge
├── lat.md/                     # This vault: the knowledge base, and the decisions in adr/
├── docs/                       # The documents for users, and the skill in skills/kessl/
├── skills -> docs/skills       # The link to the skills for agents
├── GLOSSARY.md                 # The terms
├── AGENTS.md                   # The rules for agents, and CLAUDE.md beside it
├── .depot/                     # Depot CI: workflows/ci.yml and workflows/release.yml, and the actions setup and nightly-version
├── .sampo/                     # Sampo: config.toml, and the changesets that wait for a release in changesets/
├── README.md
└── LICENSE                     # AGPL 3.0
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
| [[crates/kessl-server/src/passkey.rs]] | What a browser sees of the security key |
| [[crates/kessl-server/src/session.rs]] | The link between the passkey logic and the vault |
| [[crates/kessl-server/src/main.rs]] | The startup on a Linux machine |
| [[crates/kessl-server/src/cloudflare.rs]] | The startup on Cloudflare Workers, built only for `wasm32-unknown-unknown` |
| [[crates/kessl-core/src/client.rs]] | Where a client finds a server, and how it reaches it |
| [[crates/kessl-cli/src/bridge.rs]] | The bridge |
| [[crates/kessl-cli/src/main.rs]] | The client |

## Module boundaries

Each crate and each module depends only on the ones named below. The vault and the server library touch no machine, so the same code runs in the Linux binary and in the Worker.

- `kessl-core` → no other crate of the workspace. Cargo does not check the boundaries between its modules: their `use` lines keep them. See [[0023-one-core-crate-holds-the-vault-the-settings-and-the-client]].
- The module `vault` of `kessl-core` → no other module of the crate. It has no HTTP, starts no process, and takes the current time from its caller.
- The module `settings` of `kessl-core` → no other module of the crate. Its names and its order read no file and no variable of a process. Only its file `machine.rs` does that, and it builds only for Unix.
- The module `client` of `kessl-core` → the module `settings`, for the address of the server. It builds only for Unix. It has the `ureq` agent for that address, and it knows one route of the HTTP API: `POST /v1/pair`. It reads and writes only the pairing file of a client.
- `kessl-server` → `kessl-core`. Its library uses only the module `vault`. Outside the module `cloudflare`, the library opens no socket, reads no file, no clock, no variable, and no terminal, and starts no process: the binary in `main.rs` does that, and it gives the PIN and the keys to the library as values.
- The module `cloudflare` of `kessl-server` is the startup of the Worker inside the library. It builds only for `wasm32-unknown-unknown`, it reads the clock of JavaScript and the secrets of the Worker, and no other module uses it. See [[0022-the-worker-is-the-server-crate-built-for-webassembly]].
- The binary of `kessl-server` → the module `settings` of `kessl-core`, for its settings. The library does not use that module.
- The tests of `kessl-server` → the library of `kessl-cli`, with its cargo feature `bridge`, and the module `client` of `kessl-core`. The test of the whole chain in `tests/chain.rs` runs the loop of the bridge, and the tests reach the binary over the socket of its vault. No code in `src/` uses the bridge or the module `client`.
- `kessl-server/src/passkey.rs` → `soft-fido2-ctap` only. It has no vault, no HTTP, and no `async`, and it takes the time of each request from its caller. The module `session.rs` joins it to the vault.
- `kessl-cli` → `kessl-core`: the module `settings` for its settings, and the module `client` for the address of the server. The client talks to the server only over the HTTP API, and the bridge only over `POST /v1/pair` and `POST /v1/ctap`. The tests of the client run the binary `kessl-server`.
- The cargo feature `bridge` of `kessl-cli` is on by default. On Linux, it gives the module `bridge` of the library, the module `bridge_command` of the binary, and the command `kessl bridge`, with `soft-fido2-transport`. A build with `--no-default-features`, or for another system, has none of them. See [[0021-the-bridge-is-a-command-of-the-binary-kessl]].
