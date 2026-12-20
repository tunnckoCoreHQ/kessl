# kessl [![license](https://badgen.net/github/license/tunnckoCoreHQ/kessl)](LICENSE)

[![depot ci](https://badgen.net/github/checks/tunnckoCoreHQ/kessl/master?label=depot%20ci&icon=https://depot.dev/favicon-dark/favicon.svg)](https://github.com/tunnckoCoreHQ/kessl/commits/master)
[![nightly publish](https://badgen.net/github/checks/tunnckoCoreHQ/kessl/master/Release%20%2F%20nightly?label=nightly%20publish)](https://github.com/tunnckoCoreHQ/kessl/releases/tag/nightly)
[![stable publish](https://badgen.net/github/checks/tunnckoCoreHQ/kessl/master/Release%20%2F%20release?label=stable%20publish)](https://github.com/tunnckoCoreHQ/kessl/releases/latest)
[![stable](https://badgen.net/https/github.com/tunnckoCoreHQ/kessl/releases/latest/download/badge.json)](https://github.com/tunnckoCoreHQ/kessl/releases/latest)
[![nightly](https://badgen.net/https/github.com/tunnckoCoreHQ/kessl/releases/download/nightly/badge.json)](https://github.com/tunnckoCoreHQ/kessl/releases/tag/nightly)

A post-quantum vault for passkeys and secrets that you host yourself, in the line of [pass](https://www.passwordstore.org) and [passless](https://github.com/pando85/passless). Each entry is one [age](https://age-encryption.org) file with post-quantum encryption, in a tree of plain folders and files.

**Thank you, [Depot CI](https://depot.dev/products/ci), for powering our builds and releases.**

- **Post-quantum encryption.** Each entry is one `age` file, sealed to post-quantum recipients. A recovery key opens every file with `age` alone.
- **A CLI for pipes and agents.** A secret comes in on the standard input and goes out on the standard output. An agent asks for a service key of its own, and you confirm it with the PIN.
- **Your own server.** The CLI is a client of a server and has no use without one. The server is remote, such as a Worker in your Cloudflare account, or local, on your Linux machine, where the CLI runs it with the server key sealed to the TPM and a PIN.
- **Passkeys in the browser, when you want them.** The optional bridge shows the computer a security key, and the server signs each login with ML-DSA-65, ML-DSA-44, EdDSA, or ES256.

## Quick start

On Linux x86_64 or arm64, with a TPM and systemd 256 or newer:

```sh
curl -fsSL "https://github.com/tunnckoCoreHQ/kessl/releases/latest/download/kessl-$(uname -m)-unknown-linux-gnu.tar.gz" \
  | tar -xz -C ~/.local/bin kessl
kessl server run                                # in its own terminal: asks for a new PIN, prints the recovery key once
kessl gen | kessl add example.com/alice --username alice
kessl show example.com/alice
```

## Documentation

The documentation is in [docs](docs/index.md).

- [Install](docs/guide/install.md) the CLI, from a release, with Nix, or from source.
- Run a server [on Linux](docs/guide/server-linux.md) or [on Cloudflare Workers](docs/guide/server-workers.md).
- [Store and read secrets](docs/guide/entries.md), and give an agent a [service key](docs/guide/service-keys.md).
- Log in to websites with the passkeys of the vault through [the bridge](docs/guide/bridge.md).
- Know what each key and token gives in [Security](docs/reference/security.md).

How kessl is built, and why, is in [lat.md](lat.md/lat.md).

## License

Every crate is under the [Apache License 2.0](LICENSE) but `kessl-fido`, which links soft-fido2 for the passkeys and the bridge, and is under the [AGPL 3.0](crates/kessl-fido/LICENSE), as [ADR-0026](lat.md/adr/0026-only-the-code-on-soft-fido2-is-under-the-agpl.md) says. Only a build with the cargo feature `passkey` or `bridge` links `kessl-fido` and is under the AGPL 3.0 as a whole, such as the release binary, the Nix package, and a Worker with passkeys, and every other build is under the Apache License 2.0.
