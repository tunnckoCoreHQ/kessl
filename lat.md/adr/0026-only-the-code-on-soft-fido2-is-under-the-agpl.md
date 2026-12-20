# Only the code on soft-fido2 is under the AGPL

The crate `kessl-fido` holds all the code on `soft-fido2` and is under the AGPL 3.0. The other crates are under the Apache License 2.0, and the features that link `kessl-fido` are off by default.

kessl was under the AGPL 3.0 as a whole, because it links `soft-fido2`, as [[0005-the-license-is-agpl|ADR-0005]] said. Only two parts use `soft-fido2`: the passkey logic of the server, on `soft-fido2-ctap`, and the loop of the bridge, on `soft-fido2-transport`. The vault, the settings, the client, the HTTP API, and the CLI do not.

Now these two parts are the crate `kessl-fido`, under `AGPL-3.0-only`, as its modules `passkey` and `bridge`, each behind a cargo feature with the same name. The file `crates/kessl-fido/LICENSE` holds the text of the AGPL. The crates `kessl-core`, `kessl-server`, and `kessl-cli` are under `Apache-2.0`, and the root `LICENSE` holds its text. Two crates link `kessl-fido`, each behind cargo features that are off by default:

- `kessl-server`, with its feature `passkey`: the route `POST /v1/ctap` and the check of an entry of the kind `passkey`.
- `kessl-cli`, with its feature `bridge`: the command `kessl bridge`. Its feature `passkey` turns on the feature `passkey` of the server of `kessl server`.

A build with one of these features links `soft-fido2`, so that build is under the AGPL 3.0 as a whole. A build with none of them links no AGPL code. The release binary and the Nix package turn every feature on, so both are under the AGPL 3.0. The Worker of `wrangler.toml` turns no feature on, because the user who deploys a Worker picks what it supports. A Worker with `passkey` is under the AGPL 3.0.

The feature `passkey` of the server is off by default, so the plain build of each crate links no AGPL code, and a crate that depends on `kessl-server` gets the AGPL only when it names the feature. The passkey logic answers only the bridge, which is off by default too. A server without it still serves every other kind of entry, the service keys, and the clients. The cost is one feature in each build that serves passkeys: the release, the Nix package, and the build command of a Worker with passkeys name it.

The bridge stays the command `kessl bridge` of the binary `kessl`, behind the feature `bridge`, as [[0021-the-bridge-is-a-command-of-the-binary-kessl|ADR-0021]] says. Its feature is now off by default, because it links `soft-fido2`.

We rejected the feature `passkey` on by default, because a plain build of the server and of every crate that depends on it would then be under the AGPL, the thing this split removes. We rejected a crate under the AGPL for each of the two parts, because they share the license and the release setup, and one crate is one manifest and one line in each changeset.

## Consequences

The AGPL reaches a build only through a feature that names `kessl-fido`.

- A server without the passkey logic answers `POST /v1/ctap` with `501` and `no_passkeys`, and it asks for no PIN first. It refuses an entry of the kind `passkey` with the same answer, because it cannot read the credential to check its site and its id.
- The tests of the passkey logic and of the loop of the bridge moved with their code to `kessl-fido`. The tests of the server and of the CLI that send CTAP requests need the features, and they build the requests with `soft-fido2` as a dev-dependency. A test binary is a build with those features, and no release ships one.
- CI runs clippy and the tests with no feature and with every feature, and it checks the Worker for WebAssembly with and without `passkey`.
- The archive of a release holds the binary `kessl`, `LICENSE-AGPL`, and `LICENSE-APACHE`.
