# kessl [![license](https://badgen.net/github/license/tunnckoCoreHQ/kessl)](LICENSE)

[![depot ci](https://badgen.net/github/checks/tunnckoCoreHQ/kessl/master?label=depot%20ci&icon=https://depot.dev/favicon-dark/favicon.svg)](https://github.com/tunnckoCoreHQ/kessl/commits/master)
[![stable](https://badgen.net/https/github.com/tunnckoCoreHQ/kessl/releases/latest/download/badge.json)](https://crates.io/crates/kessl-cli)
[![nightly](https://badgen.net/https/github.com/tunnckoCoreHQ/kessl/releases/download/nightly/badge.json)](https://github.com/tunnckoCoreHQ/kessl/releases/tag/nightly)

kessl is a self-hosted, post-quantum vault for passkeys and secrets. It stores entries as plain [age](https://age-encryption.org) files on your own storage and works from the CLI or as a virtual security key in your browser.

**Thank you, [Depot CI](https://depot.dev/products/ci), for powering our builds, releases, and publishing.**

## Highlights

- **Post-quantum passkeys and PRF.** ML-DSA, EdDSA, and ES256 credentials all support PRF. On Linux, a bridge exposes kessl as a virtual security key for your browser, and private keys stay off the client.
- **Post-quantum encryption.** Each entry has its own key inside a dedicated `age` file, encrypted to post-quantum recipients. kessl uses `age` directly with no custom cryptography.
- **No lock-in.** The vault is a plain folder tree of `age` files. Your offline recovery key decrypts every file with `age` alone.
- **Privacy.** kessl hashes vault paths before writing to storage, so a leaked copy reveals no keys, entry names, or secret types.
- **Self-hosted.** Run kessl on Linux with its key sealed to your TPM and a PIN, or deploy it on Cloudflare Workers. Store the vault on local disk, S3, or R2.
- **Agent access.** Approve a scoped service key with your PIN instead of giving an agent full vault access.

## Quick start

On Linux, with a TPM, systemd 256 or newer, and a stable Rust toolchain. Cargo installs the last release from crates.io, and the page [Install](docs/guide/install.md#a-nightly) says how to install a nightly:

```sh
cargo install --locked kessl-cli --features server,passkey,bridge
kessl server run                                # in its own terminal: asks for a new PIN, prints the recovery key once
kessl gen | kessl add example.com/alice --username alice
kessl show example.com/alice
```

## Documentation

The documentation is in [docs](docs/index.md).

- [Install](docs/guide/install.md) the CLI, from crates.io, from a release, with Nix, or from source.
- Run a server [on Linux](docs/guide/server-linux.md) or [on Cloudflare Workers](docs/guide/server-workers.md).
- [Store and read secrets](docs/guide/entries.md), and give an agent a [service key](docs/guide/service-keys.md).
- Log in to websites with the passkeys of the vault through [the bridge](docs/guide/bridge.md).
- Know what each key and token gives in [Security](docs/reference/security.md).

How kessl is built, and why, is in [lat.md](lat.md/lat.md).

## License

Every crate is under the [Apache License 2.0](LICENSE) but `kessl-fido`, which links soft-fido2 for the passkeys and the bridge, and is under the [AGPL 3.0](crates/kessl-fido/LICENSE), as [ADR-0026](lat.md/adr/0026-only-the-code-on-soft-fido2-is-under-the-agpl.md) says. Only a build with the cargo feature `passkey` or `bridge` links `kessl-fido` and is under the AGPL 3.0 as a whole, such as the release binary, the Nix package, and a Worker with passkeys, and every other build is under the Apache License 2.0.
