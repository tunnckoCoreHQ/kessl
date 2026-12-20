---
description: Pair the CLI, the bridge, or another client with a server on another machine, and remove a client.
---

# Pair a client

Every client pairs with a server once and gets a client token of its own. A client on the machine of the server pairs itself over the socket, with no step. A client on another machine pairs with a pairing URL, which works once, for ten minutes.

## A client on another machine

The server must listen on a TCP address too. TCP has no TLS yet, so the pairing code, the client token, the PIN, and every secret cross the network in plain text. Use a network that you trust. A server on Cloudflare Workers has HTTPS and needs no such step.

```sh
kessl server run --listen 192.168.1.10:7377
```

On a machine that has a client with the access `full`, ask for a pairing URL. The access is `full` for the CLI, and `sign` for the bridge.

```sh
kessl clients add laptop --access full --address http://192.168.1.10:7377
```

The command prints the pairing URL, and a QR code of it on a terminal, for a phone. On the new machine, pair with that URL:

```sh
kessl pair 'http://192.168.1.10:7377/#...'      # the CLI
kessl bridge pair 'http://192.168.1.10:7377/#...'   # the bridge
```

The client keeps the address of the server and its client token, so every later command finds the server with no flag. A new pairing of the same vault replaces the one before it.

## List and remove clients

```sh
kessl clients                                   # <id>  kessl  full  paired
kessl clients rm laptop                         # its client token stops working at once
```

The server keeps the paired clients as plain files in its storage, so `kessl server clients` changes them on the machine of the server with no running server and no PIN. It takes the same commands, and its pairing URL takes the address of the setting `listen` when you give no `--address`.

## What each access gives

| Access | What the client token gives |
| --- | --- |
| `full` | Every request of the HTTP API |
| `sign` | Only the requests of a security key, and the state of the server. It gives the secret of no entry. |

The page [Security](../reference/security.md) says what a leaked client token gives.
