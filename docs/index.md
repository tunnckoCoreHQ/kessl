---
description: kessl is a self-hosted, post-quantum vault for passkeys and secrets.
sidebar:
  label: Introduction
---

# kessl

kessl is a self-hosted, post-quantum vault for passkeys and secrets. It stores entries as plain [age](https://age-encryption.org) files on your own storage and works from the CLI or as a virtual security key in your browser.

An entry is a note, an API key, a password, a TOTP or HOTP key, a passkey, or a seed for derived keys. The [kinds](reference/kinds.md) page gives what the server does with each one.

## Highlights

- **Post-quantum passkeys and PRF.** ML-DSA, EdDSA, and ES256 credentials all support PRF. On Linux, a bridge exposes kessl as a virtual security key for your browser, and private keys stay off the client.
- **Post-quantum encryption.** Each entry has its own key inside a dedicated `age` file, encrypted to post-quantum recipients. kessl uses `age` directly with no custom cryptography.
- **No lock-in.** The vault is a plain folder tree of `age` files. Your offline recovery key decrypts every file with `age` alone.
- **Privacy.** kessl hashes vault paths before writing to storage, so a leaked copy reveals no keys, entry names, or secret types.
- **Self-hosted.** Run kessl on Linux with its key sealed to your TPM and a PIN, or deploy it on Cloudflare Workers. Store the vault on local disk, S3, or R2.
- **Agent access.** Approve a scoped service key with your PIN instead of giving an agent full vault access.

## The parts

You use kessl through the CLI, the command `kessl`. The CLI is a client of a server that holds the vault, and it has no use without one. The server is remote, such as a Worker on Cloudflare, or local, run by the CLI itself on a Linux machine.

| Part | What it does | Do you need it |
| --- | --- | --- |
| The CLI | Stores and reads entries through a server. Every command works in a pipe. | Yes |
| A server | Holds one vault and answers requests. It runs on a Linux machine through the CLI, or on Cloudflare Workers. | One for each vault, on any machine that your CLI can reach |
| The bridge | Shows the computer a security key, so that a browser can log in with the passkeys of the vault. It runs through the CLI on Linux. | Only to log in to websites with passkeys |

The local server and the bridge are optional parts of the CLI, and the binary of a release has both. A CLI that uses a remote server needs neither of them.

## Where to go next

| You want to | Read |
| --- | --- |
| Install the CLI | [Install](guide/install.md) |
| Keep a vault on your Linux machine | [Run a server on Linux](guide/server-linux.md) |
| Keep a vault on Cloudflare Workers | [Run a server on Cloudflare Workers](guide/server-workers.md) |
| Store and read secrets | [Store and read secrets](guide/entries.md) |
| Unlock the server, and know when it locks | [Lock and unlock](guide/lock.md) |
| Use the vault from another machine | [Pair a client](guide/pairing.md) |
| Let an agent read secrets with no person there | [Service keys](guide/service-keys.md) |
| Log in to websites with the passkeys of the vault | [The bridge](guide/bridge.md) |
| Keep more than one vault | [Vaults](guide/vaults.md) |
| Replace the server key or the PIN | [A new server key](guide/new-key.md) |
| Start the server with the session of the user | [systemd](guide/systemd.md) or [NixOS](guide/nixos.md) |
| Know what each key and each token gives | [Security](reference/security.md) |
| Look up a command, a setting, a route, or a term | [Commands](reference/commands.md), [Exit codes](reference/exit-codes.md), [Settings](reference/settings.md), [HTTP API](reference/api.md), [Glossary](reference/glossary.md) |

## Limits

- The server runs on Linux or on Cloudflare Workers. The bridge runs on Linux only, because it needs `/dev/uhid`.
- An unlocked server asks for no touch and no security key PIN on a login. The unlock with the PIN is the one consent.
- A server listens on a TCP address only when you ask for one, and TCP has no TLS yet. Every secret crosses that network in plain text.
- The list of paired clients is plain JSON in the storage. Whoever can write to the storage can add a client.
- The use counter of a passkey is always zero.
- A copy of the storage from before a new server key still opens with the old server key.
- No test runs a real browser, a real `/dev/uhid`, a real pinentry program, or a prompt in a terminal.
