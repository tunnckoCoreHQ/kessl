---
description: When a server on Linux is locked, how the PIN unlocks it, and when it locks itself.
---

# Lock and unlock

A server on a Linux machine starts locked. While it is locked, it holds no server key in memory and opens no entry. The PIN unlocks it, and after 10 minutes with no use of an entry it locks itself again.

A server on Cloudflare Workers has no PIN, so this page does not apply to it.

## The prompt

When a login in a browser or a command of the CLI needs an entry, a locked server shows a prompt for the PIN. It runs the program `pinentry` of the machine, or the program of the setting `pinentry`. With the right PIN, it unlocks and answers the same request, so the client sees only a slower answer.

- You have three tries.
- After a cancel or three wrong PINs, the request fails, and the server shows no prompt for 30 seconds.
- One prompt shows at a time. The requests that come while it shows wait for its answer.

```text
$ kessl server run
kessl server: the server starts locked, and it asks for the PIN when a request needs an entry
kessl server: listening on /run/user/1000/kessl/default.sock
```

On a machine with no pinentry program, the server says so when it starts, and a locked server refuses every request for an entry. Then unlock it with the CLI.

## Unlock and lock with the CLI

```sh
kessl unlock      # asks for the PIN
kessl status      # unlocked  locks in 9m 58s
kessl lock
```

The command `kessl unlock` takes the PIN from the variable `KESSL_PIN`, else from a standard input that is no terminal, else from a prompt with no echo.

## The idle lock

An unlocked server locks itself after 10 minutes with no use of an entry. A use is a request that reads, stores, changes, or removes an entry, or a login with a passkey. A request for the status is no use, so a status bar that asks every minute keeps no server unlocked.

The setting `lock-after` sets another idle time, such as `30m` or `8h`. The value `never` turns the idle lock off.

```sh
kessl server run --lock-after 30m
```

## A start with no person there

The variable `KESSL_PIN` gives the PIN to a machine that must start with no person there. With it, `kessl server run` unlocks when it starts. A new vault takes its PIN from the variable with no prompt, and the command prints the recovery key to its standard output, which is the log of a service.

The PIN is then on the machine, so the machine alone opens the server key. Such a server still locks itself after its idle time, and then it waits for a person, unless it runs with `--lock-after never`. An agent that must work with no person there needs a [service key](service-keys.md) instead.
