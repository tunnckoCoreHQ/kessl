---
description: Install the CLI from a release, with Nix, or from source, with the parts that you need.
---

# Install

The CLI is one binary, `kessl`. Two parts of it are optional: the server, which keeps a vault on a Linux machine, and the bridge, which shows the computer a security key. The binary of a release has both parts. A build from source has only the parts that you turn on.

## From a release

A release has the binary for Linux x86_64 and Linux arm64. It needs glibc 2.39 or newer. These commands put the binary of the latest release in `~/.local/bin`:

```sh
mkdir -p ~/.local/bin
curl -fsSL "https://github.com/tunnckoCoreHQ/kessl/releases/latest/download/kessl-$(uname -m)-unknown-linux-gnu.tar.gz" \
  | tar -xz -C ~/.local/bin kessl
kessl --version
```

For the last nightly, put `releases/download/nightly/` in place of `releases/latest/download/`. The page of the [releases](https://github.com/tunnckoCoreHQ/kessl/releases) has the notes of each version.

## With Nix

The flake gives the package `kessl`, with both parts, for `x86_64-linux` and `aarch64-linux`. The page [NixOS](nixos.md) gives the module that runs the server and the bridge.

```sh
nix run github:tunnckoCoreHQ/kessl -- --help
```

## From source

The file `rust-toolchain.toml` picks the toolchain, so rustup is enough. The binary is `target/release/kessl`.

```sh
cargo build --release -p kessl-cli                                                     # the CLI alone
cargo build --release -p kessl-cli --features server,passkey,bridge,kessl-server/s3    # every part, as in a release
```

| Cargo feature | What it adds |
| --- | --- |
| `server` | The commands `kessl server`, which run a server on the Linux machine of the CLI. This server keeps no passkey. |
| `passkey` | The feature `server`, and passkeys in that server |
| `bridge` | The command `kessl bridge`, which runs the bridge. It has an effect only on Linux. |
| `kessl-server/s3` | A storage with the S3 API for the server |

Every feature is off by default. The features `passkey` and `bridge` add the crate `kessl-fido`, which is under the AGPL 3.0, so a build with either one is under the AGPL 3.0 as a whole. Every other build is under the Apache 2.0.
