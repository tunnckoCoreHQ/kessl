---
description: What each key, token, and copy of the storage gives to whoever holds it.
---

# Security

The vault has three layers of keys, and each secret around it gives less than the one before. This page says what each one gives to whoever holds it.

1. Each entry file has its own entry key, which `age` makes new for that file.
2. Each entry file has one slot for the server key and one for the recovery key. A slot is a copy of the entry key, and any one slot opens the entry.
3. On a Linux machine, the PIN and the machine together open the server key. The recovery key has no PIN, and you keep it offline.

## What each secret gives

| Secret | Where it is | What it gives |
| --- | --- | --- |
| The server key | In the file `server.key`, encrypted with the PIN and sealed to the machine. In the memory of an unlocked server. | Every entry |
| The PIN | With you | The server key, on that machine only |
| The recovery key | With you, offline | Every entry, with `age` alone |
| A client token of the access `full` | In its client, and as a hash in the storage | What the HTTP API gives while the server is unlocked: the secret of every entry but the credential of a passkey, a login with each passkey, a change or a delete of each entry, the clients, a new pairing code, and a lock |
| A client token of the access `sign` | In the bridge, and as a hash in the storage | What a security key gives for a site that the request names: the id of each passkey of that site, a login with each one, and a new passkey. No secret, no other kind, no list of sites, no lock, and no unlock. |
| A service key | With the agent. No file holds it. | What its access gives, also from a locked server. With a copy of the storage, it gives the server key. |
| A copy of the storage | Wherever the storage is | No entry. It shows the shape of the vault, as the section below says. |

## The server key on Linux

The PIN encrypts the server key with the `scrypt` recipient of `age`. Then `systemd-creds --user` seals the result to the TPM, to the installation, and to the account. So the file `server.key` on another machine opens nothing, and the machine without the PIN opens nothing. On the machine itself, whoever runs as your account can unseal the file and guess a short PIN, so a longer PIN protects better there.

The variable `KESSL_PIN` puts the PIN on the machine, and then the machine alone opens the server key.

On Cloudflare Workers, a secret of the Worker holds the server key with no PIN. There, the client tokens, the secrets of the Worker, and the bucket protect the vault.

## A service key

The storage holds one file for each service key, `service-keys/<id>.age`, and that file holds the server key, encrypted to the service key. So a locked server answers a request with a service key and stays locked. The access is a rule of the HTTP API, not of the encryption. Whoever holds a service key and a copy of the storage opens that file with `age` and has the server key. Remove a service key that leaked. A new server key stops every service key too.

## What a copy of the storage shows

A copy of the storage shows how many sites, entries, and service keys the vault has and had, the id of each entry, and the size of each file. It shows no site name, no entry name, and no secret.

No file names the kind of its entry, but a copy can hint at it. The size of a file follows the length of its entry, and a passkey is larger than a short password. A new entry of every kind has an id of 32 bytes. An older entry can have an id of 16 bytes, and then it is no passkey from a browser. The id of a passkey is its credential id, which its website knows too.

The paired clients are plain JSON files in the storage: the name, the access, and the hash of the client token of each client. So whoever can write to the storage, such as the holder of the keys of an S3 bucket, can add a client. That client gets what its access gives while the server is unlocked.

## The socket and TCP

A server on Linux listens on a Unix socket in the runtime folder of your account, which the login closes to every other account. So no other account sends a request to the server, or puts a socket of its own in its place. A process that runs as your account can pair over the socket and can read the client tokens, so the access `sign` limits what a leaked client token of the bridge gives, and not what such a process can do.

With `--listen`, the server listens on a TCP address too. Then every process that reaches that address can send a request, and TCP has no TLS yet.

The CLI and the bridge use no HTTP proxy, because a proxy would get every secret in plain text. They ignore the variables `ALL_PROXY`, `HTTPS_PROXY`, and `HTTP_PROXY`.
