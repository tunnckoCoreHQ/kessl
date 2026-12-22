# One core crate holds the vault, the settings, and the client

One library crate, `kessl-core`, holds the vault, the settings, and the client as modules, and each program depends on it alone.

The workspace had three library crates for the code that more than one program uses: `kessl-vault` for the vault, `kessl-settings` for the settings, and `kessl-client` for what the bridge and the CLI share to reach a server. Each crate had its own manifest, its own place in the fixed group of Sampo, and its own line in each changeset. The bridge and the CLI each needed two of them, and the server needed all three. No program outside the workspace used one of them alone, so the split gave nobody a smaller crate to download.

Now one library crate, `kessl-core`, holds the three as the modules `vault`, `settings`, and `client`, and each program depends on `kessl-core` alone. The module `client` builds only for Unix, as the crate `kessl-client` did, because it reaches a server over a Unix socket and takes the settings of a Linux machine. So `kessl-core` compiles for `wasm32-unknown-unknown` with the modules `vault` and `settings`, as the two crates did, and a server on Cloudflare Workers does not compile `ureq`.

We lose a check that cargo gave. The crate `kessl-vault` could not use HTTP, because its manifest had no HTTP crate. Now `ureq` is a dependency of `kessl-core` on Unix, and only the `use` lines keep it out of the module `vault`. The job `wasm` still fails when the module `vault` or `settings` uses a crate that does not build for WebAssembly. The server library uses only the module `vault`, and it now compiles the module `settings` too, which is small.

We rejected a fourth crate that only re-exports the three, because the programs would depend on one crate, but the workspace would keep the three manifests and add a fourth.

## The sealed server key

The module `vault` also holds the sealed server key: the trait `KeyProtection`, the seal of a server key with a PIN or with none, its open, and the check of a new PIN.

Three parts of kessl keep a server key: the commands of `kessl server`, the Worker, and the server library. The server library held the seal and the open, it asked the form of the unsealed bytes in four places, and the commands and the Worker leaned on that form too. Now the module [[crates/kessl-core/src/vault/server_key.rs]] holds the form, and the server asks it only whether the server key has a PIN. So the form has one owner, and the tests of the form need no `tokio` and no router. The crate `kessl-server` re-exports `KeyProtection`, `seal_server_key`, `open_server_key`, and `check_pin`, so the commands of `kessl server` and the Worker did not change. Its `Error` keeps its variants for the PIN, which its router matches on.

The module `vault` now knows the PIN of a vault, but it still has no HTTP and starts no process: each host gives its key protection as a value, such as `systemd-creds` on a Linux machine. We rejected to keep the module in the crate `kessl-server`, because the commands of `kessl server` read and write the same form, and a test of the server needs `tokio` and a router.

## The contract of the HTTP API

The module `api` holds the bodies of the HTTP API and the pairing URL, and it builds for WebAssembly as `vault` and `settings` do. The server library uses it with `vault`, and the clients use it with `client`.

The server, the Worker, the CLI, and the module `client` sent and read the same JSON, and each wrote its fields on its own. Now the module [[crates/kessl-core/src/api.rs]] holds them, so a field that one side renames fails to compile on the other. See [[overview#The contract of the HTTP API]].

## The paired clients

The module `vault` also holds the paired clients: their files in `clients/`, the pairing codes, and the client tokens. The server keeps only the check of the access of a request.

The crate `kessl-server` held the clients in a module of its own, with its own versioned read, its own conditional write, its own check of an id, and its own random hex. It took a `Clock`, where the vault takes the time from its caller. So the layout of a vault had two owners. Now [[crates/kessl-core/src/vault/clients.rs#Clients]] holds the clients with the code of the vault, and each call that needs the time takes it from its caller. The Worker, the Linux host, and the commands of `kessl server` use it, and the server asks it only for the access of a client token. So the tests of the pairing run on a storage in memory with no router, and the tests of the access stay in the server.

The types `Client`, `ClientAccess`, `PairingCode`, and `Paired` moved with the clients, and the module `api` uses them as it uses `ServiceKey`. A random id, code, or token comes from `rand`, as the id of an entry does. So a machine that gives no random bytes makes the request panic, where the server crate answered `500`. A storage that fails and a file of a client that is not valid give the errors of the vault, with their messages.

We rejected methods of `Vault` for the clients, as the service keys have, because a locked server holds no server key and still needs its clients.
