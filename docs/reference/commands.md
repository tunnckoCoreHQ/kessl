---
description: Every command of the CLI, what it reads, and what it prints.
---

# Commands

The CLI is the command `kessl`, a client of a remote server or of a local one that `kessl server` runs. The command `kessl --help` lists the commands of your build, and `kessl <command> --help` gives the flags of one. The commands `kessl server` and `kessl bridge` exist only in a build with their part.

## Rules of the client commands

These rules hold for every command but `kessl server` and `kessl bridge`.

- A command that needs a secret reads it from the standard input. It fails when the standard input is a terminal or is empty.
- Only `kessl unlock` and `kessl service-key add` may prompt.
- A value goes to the standard output alone, with one line end after it. An error goes to the standard error, and the standard output stays empty.
- With `--json`, the answer is JSON on the standard output, and an error is the JSON `{"error", "message"}` on the standard error.
- A command waits two minutes for the server, so a locked server has time to show its prompt.
- With a service key in the variable `KESSL_SERVICE_KEY`, no command prompts. The page [Service keys](../guide/service-keys.md) gives the commands that a service key allows.
- Each kind of failure has its own [exit code](exit-codes.md).

## The vault and its entries

| Command | Standard input | Standard output |
| --- | --- | --- |
| `kessl status` | | `locked` or `unlocked`, and the time until the idle lock |
| `kessl lock` | | |
| `kessl unlock` | The PIN, when `KESSL_PIN` is not set | |
| `kessl ls [site]` | | One line for each entry: `<site>/<name>`, the kind, and the id |
| `kessl show <entry>` | | The secret value |
| `kessl add <entry>` | The secret | The id of the new entry |
| `kessl set <entry>` | The secret | |
| `kessl rm <entry>` | | |
| `kessl code <entry>` | | The next code of a `totp` or `hotp` entry |
| `kessl derive <entry> <context> [--length 32]` | | The derived key of a `seed` entry, as hex |
| `kessl gen` | | A new random secret |
| `kessl vault` | | The vault name and where it comes from |
| `kessl settings` | | Every setting of the server, the bridge, and the CLI, with its value and its place |

An entry is `<site>/<name>`, or `<site>/<id>` when the site holds several entries with the name. The fields of a line of output have a tab between them.

### The secret value of each kind

The command `show` prints one field of the secret, and `add` and `set` read the same field. So `kessl show a/b | kessl add c/d --kind <kind>` copies a secret. The commands `add` and `set` drop one line end from the end of the standard input.

| Kind | The value | Flags of `add` and `set` |
| --- | --- | --- |
| `password`, the default of `--kind` | The password | `--username` |
| `note` | The text | |
| `api_key` | The key | |
| `totp` | The key in base32 | `--digits` (6), `--period` (30), `--algorithm` (`sha1`) |
| `hotp` | The key in base32 | `--digits` (6), `--counter` (0), `--algorithm` (`sha1`) |
| `seed` | The 32 bytes in base64 | |
| `passkey` | The credential in base64, for `add` and `set` only. The command `show` fails, because the server gives no credential. | |

With `--json`, `add` and `set` read the whole secret as JSON, such as `{"kind": "password", "username": "alice", "password": "..."}`, and take no `--kind` and no flag of a kind.

### The flags of `gen`

| Recipe | Flags |
| --- | --- |
| `characters`, the default of `--recipe` | `--length` (20), `--sets` (every set): `lowercase`, `uppercase`, `digits`, `symbols`, with commas between |
| `pronounceable` | `--length` (12) |
| `mask` | `--mask`, which the recipe needs |
| `phrase` | `--words` (6), `--separator` (`-`) |
| `bip39` | `--words` (12) |
| `uuid` | |

The page [Kinds](kinds.md) says what each recipe makes.

## Clients and service keys

| Command | Standard output |
| --- | --- |
| `kessl pair <url>` | |
| `kessl clients` | One line for each client: its id, name, access, and `paired` or `waiting` |
| `kessl clients add <name> --access <full\|sign> [--address <url>]` | The pairing URL of the new client |
| `kessl clients rm <client>` | |
| `kessl service-key add <name> [--access read\|write]` | The new service key, once |
| `kessl service-key ls` | One line for each service key: its name, access, and id |
| `kessl service-key rm <name>` | |

The pages [Pair a client](../guide/pairing.md) and [Service keys](../guide/service-keys.md) say how to use them.

## The server

These commands run a server on the Linux machine of the CLI. They need the part `server`.

| Command | What it does |
| --- | --- |
| `kessl server init` | Makes the vault: asks for a new PIN twice, and prints the recovery key once |
| `kessl server run` | Listens on the socket of the vault. With no vault, it makes one first. |
| `kessl server join` | Makes the server key of a second server, and prints its recipient |
| `kessl server add-server <recipient>` | Gives the server key of another server a slot in every file |
| `kessl server copy <url>` | Makes the storage of the server and another storage hold the same files |
| `kessl server recover [--replace <recipient>]` | Gives the server a new server key, with the recovery key |
| `kessl server rotate` | Gives the server a new server key, with the PIN |
| `kessl server pin` | Gives the vault a new PIN |
| `kessl server clients` | Lists, adds, and removes paired clients, with no running server |

The pages [Run a server on Linux](../guide/server-linux.md), [Two servers](../guide/servers.md), and [A new server key](../guide/new-key.md) say how to use them.

## The bridge

These commands need the part `bridge`, on Linux.

| Command | What it does |
| --- | --- |
| `kessl bridge` | Makes the security key on `/dev/uhid` and passes its requests to the server |
| `kessl bridge pair <url>` | Pairs the bridge with a server on another machine |

The page [The bridge](../guide/bridge.md) says how to use them.
