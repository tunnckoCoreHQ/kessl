# One core crate holds the vault, the settings, and the client

One library crate, `kessl-core`, holds the vault, the settings, and the client as modules, and each program depends on it alone.

The workspace had three library crates for the code that more than one program uses: `kessl-vault` for the vault, `kessl-settings` for the settings, and `kessl-client` for what the bridge and the client `kessl` share to reach a server. Each crate had its own manifest, its own place in the fixed group of Sampo, and its own line in each changeset. The bridge and the client `kessl` each needed two of them, and the server needed all three. No crate goes to crates.io, so the split gave nobody a smaller crate to download.

Now one library crate, `kessl-core`, holds the three as the modules `vault`, `settings`, and `client`, and each program depends on `kessl-core` alone. The module `client` builds only for Unix, as the crate `kessl-client` did, because it reaches a server over a Unix socket and takes the settings of a Linux machine. So `kessl-core` compiles for `wasm32-unknown-unknown` with the modules `vault` and `settings`, as the two crates did, and a server on Cloudflare Workers does not compile `ureq`.

We lose a check that cargo gave. The crate `kessl-vault` could not use HTTP, because its manifest had no HTTP crate. Now `ureq` is a dependency of `kessl-core` on Unix, and only the `use` lines keep it out of the module `vault`. The job `wasm` still fails when the module `vault` or `settings` uses a crate that does not build for WebAssembly. The server library uses only the module `vault`, and it now compiles the module `settings` too, which is small.

We rejected a fourth crate that only re-exports the three, because the programs would depend on one crate, but the workspace would keep the three manifests and add a fourth.
