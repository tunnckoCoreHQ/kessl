---
updated: 2026-12-20
---

# Architecture

> Last updated: 2026-12-20

kessl has two kinds of parts. A server holds the encrypted entries and answers requests. A client asks a server. This page says what each crate owns, how a request flows, and the contracts between the crates. `GLOSSARY.md` owns the terms.

## System Overview

A server holds the vault in a storage that it reaches through four operations: get, put, list, and delete. Each entry is one encrypted file. While the server is unlocked, it opens the entries with its server key and answers every request at once, with no PIN and no prompt. While it is locked, it refuses.

A client holds no slot and opens no entry. It sends a request with its client token, and the server returns a value, a code, a derived key, or a signature. The bridge is the first client: the computer sees it as a security key, and it passes each request of a browser to the server.

Every kind of entry goes the same way through the storage and the encryption. A kind decides only what the secret holds and what the server does with it.

## Component Map

| Component | Location | Responsibility |
|-----------|----------|---------------|
| Vault | `crates/kessl-vault` | Entries, kinds, slots, the storage layout, the generator, the codes, and the derived keys |
| Server library | `crates/kessl-server/src/lib.rs` | The `axum` router, the locked and unlocked state, and the passkey logic on `soft-fido2-ctap` |
| Server binary | `crates/kessl-server/src/main.rs` | The startup: flags, the storage, and the protection of the server key |
| Bridge | `crates/kessl-bridge` | The virtual security key on `soft-fido2-transport`, and the calls to the server |

The server library takes its storage and its key protection as values. It starts no process, opens no socket, and reads no file, so the same router can run on another host later with a different startup.

## Storage

The vault is a tree of files in an `object_store` storage: a local folder, or a storage with the S3 API.

```
vault/
  meta.age
  <site hash>/
    <entry id>.age
```

- Every file is an `age` file in the binary format, encrypted to every recipient of the vault. Each recipient is one slot. The recipients are `age::pq` recipients.
- `meta.age` holds this JSON: `{"version": 1, "site_key": "<base64 of 32 random bytes>", "recipients": ["age1pq1...", "..."]}`. The first recipients are the server key and the recovery key.
- The site hash is the lowercase hex of the first 16 bytes of HMAC-SHA-256 with the site key over the site as UTF-8.
- An entry id is 32 lowercase hex characters from 16 random bytes. The id of a passkey is the lowercase hex of its credential id.
- An entry file holds this JSON:

```json
{
  "version": 1,
  "id": "9f2c...",
  "site": "example.com",
  "name": "alice",
  "created": 1766188800,
  "updated": 1766188800,
  "secret": { "kind": "password", "username": "alice", "password": "..." }
}
```

The recovery key opens any file with the `age` format alone, without kessl.

## Kinds

| Kind | Secret | What the server does on request |
|------|--------|--------------------------------|
| `note` | `text` | Returns the text |
| `api_key` | `key` | Returns the key |
| `password` | `username` (optional), `password` | Returns them |
| `totp` | `key` (base32), `digits`, `period`, `algorithm` | Returns the current code |
| `hotp` | `key` (base32), `digits`, `counter`, `algorithm` | Returns the next code and stores the new counter |
| `passkey` | `credential` (base64 of the `soft-fido2-ctap` credential) | Signs a login and gives a PRF output |
| `seed` | `seed` (base64 of 32 random bytes) | Returns a derived key for a context |

The generator makes a new secret from a recipe and stores nothing. A recipe names one of these: random characters from chosen sets, a pronounceable word, a pattern mask, a phrase of dictionary words, a BIP39 mnemonic, or a UUID.

## Data Flow

### A passkey login in a browser

```
Website asks the browser for a passkey
  → Browser sends a CTAP request to the security key it sees
    → Bridge (crates/kessl-bridge) reads the CTAPHID packets from /dev/uhid
      → POST /v1/ctap on the server, with the client token
        → Server loads the passkeys of the site from the vault
          → soft-fido2-ctap signs, and computes the PRF output when asked
        ← Server stores what changed, then returns the CTAP response
      ← Bridge writes the response as CTAPHID packets
    ← Browser gives the result to the website
```

Creating a passkey goes the same way. The server stores the new passkey as an entry before it answers.

### A request for any other entry

```
Client → HTTP request with the client token
  → Server finds the folder of the site by its site hash
    → Vault opens the entry file with the server key
  ← Server returns the secret, a code, or a derived key
```

## Contracts

### The HTTP API of the server

Every request has the header `Authorization: Bearer <client token>`. A request without the right token gets `401`. A request for an entry while the server is locked gets `423`. An error is the JSON `{"error": "<code>", "message": "<text>"}`.

| Request | Answer |
|---------|--------|
| `GET /v1/status` | `{"locked": false}` |
| `POST /v1/lock` | `204`. The server drops its server key from memory. |
| `POST /v1/unlock` | `204`. The server loads its server key again. |
| `GET /v1/entries` | Every entry without its secret: `id`, `site`, `name`, `kind`, `created`, `updated`. With `?site=<site>`, only the entries of that site. |
| `POST /v1/entries` | Body `{"site", "name", "secret"}`. `201` with the new entry without its secret. The server sets the id and the times. |
| `GET /v1/entries/{site}/{id}` | The entry with its secret |
| `PUT /v1/entries/{site}/{id}` | Body `{"name", "secret"}`. Replaces them. |
| `DELETE /v1/entries/{site}/{id}` | `204` |
| `POST /v1/entries/{site}/{id}/code` | `{"code": "123456"}` for a `totp` or `hotp` entry |
| `POST /v1/entries/{site}/{id}/derive` | Body `{"context": "<text>", "length": 32}`. `{"key": "<hex>"}` for a `seed` entry. |
| `POST /v1/generate` | Body: a recipe. `{"value": "<text>"}` |
| `POST /v1/ctap` | The contract of the bridge, below |

### The bridge and the server

- The bridge sends `POST /v1/ctap` with the body of one CTAPHID `CBOR` message: the CTAP command byte, then the CBOR parameters. The content type is `application/octet-stream`.
- The server answers `200` with the CTAP response: the status byte, then the CBOR data.
- On any other answer, and when the server does not answer, the bridge returns the one byte `0x7F` to the browser.
- The bridge holds only the address of the server and the client token.

### What a browser sees

These facts hold for every request, and Chromium needs each one.

- The security key has no PIN, and it reports built-in user verification that is always on. While the server is unlocked, user presence and user verification are always given. So a browser shows no PIN dialog, and the PRF output of a passkey never changes.
- It lists the extensions `credProtect` and `hmac-secret`, and one PIN/UV protocol for the key agreement that `hmac-secret` needs.
- It lists the algorithms ML-DSA-65, ML-DSA-44, EdDSA, and ES256. The website picks by its own order.
- Every passkey is stored in the vault and is discoverable.
- The use counter of a passkey is always zero. See `docs/adr/0004-passkey-use-counters-are-always-zero.md`.
- A new passkey is marked as able to be backed up, because a recovery key and later a second server can open it.
- The server refuses the CTAP reset command and offers no credential management over CTAP. The HTTP API deletes entries.
- An answer for an ML-DSA-65 passkey has up to 92 CTAPHID packets. The bridge waits one millisecond after each packet that it writes, because the kernel keeps at most 63 unread packets for a reader and drops the rest.

### The server on a machine

The command `kessl-server init` makes a vault: it makes the server key and the recovery key, writes `vault/meta.age`, seals the server key, makes the client token, and prints the recovery key once. The command `kessl-server run` unseals the server key, opens the vault, and listens.

| Setting | Flag | Default |
|---------|------|---------|
| The folder of the server's own files | `--dir` | `$XDG_CONFIG_HOME/kessl` |
| The storage of the vault, as a URL | `--store` | `file://$XDG_DATA_HOME/kessl` |
| The address to listen on | `--listen` | `127.0.0.1:7377` |

The folder holds two files: `server.key`, the sealed server key, and `client.token`. The bridge takes `--server` (default `http://127.0.0.1:7377`) and `--token-file` (default: `client.token` in the same folder).

## Key Abstractions

### The key protection

- **What**: Two operations, seal and unseal, on the bytes of the server key.
- **Where**: A trait in `crates/kessl-server`. The binary gives the one for a Linux machine.
- **Why it matters**: On a Linux machine the protection is `systemd-creds --user`, which binds the sealed bytes to the TPM, to the installation, and to the user. Another host gives another protection, and the router does not change.

### The session of a CTAP request

- **What**: The passkeys of one site, held in memory for one CTAP request.
- **Where**: `crates/kessl-server`.
- **Why it matters**: `soft-fido2-ctap` calls its storage without `async`, and the vault is `async`. The server loads the passkeys of the site first, runs the request against memory, then stores what changed, and only then answers.

## External Dependencies

| Dependency | What kessl uses it for |
|------------|------------------------|
| `soft-fido2-ctap` 0.21, with `experimental-ml-dsa` | The passkey logic: CTAP, the signatures, `hmac-secret` |
| `soft-fido2-transport` 0.21 | CTAPHID and the virtual device on `/dev/uhid` |
| `age` 0.13 | The encryption of every file, with post-quantum recipients |
| `object_store` 0.14 | The storage: a local folder, or the S3 API |
| `axum` 0.8 | The HTTP server |
| `systemd-creds` | The seal of the server key on a Linux machine |

## Changes Log

- 2026-12-20: First version, written before the code as the contract for it.
