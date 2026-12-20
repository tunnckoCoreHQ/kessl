---
name: kessl
description: Read, store, and generate secrets with the `kessl` command-line client of a kessl vault. Use when a task needs a password, an API key, a TOTP code, or a derived key, or when it must store a new secret.
---

# kessl

`kessl` asks a running kessl server for secrets. Only `kessl unlock` may prompt, for the PIN. A locked server can ask its owner for the PIN in a window of its own, so a command can wait two minutes. A secret comes in on the standard input, and a value goes out on the standard output alone.

## Rules

- Never print a secret into the conversation, a log, or a file. Pipe it to the command that needs it: `kessl show example.com/alice | some-command --password-stdin`.
- The service key in `KESSL_SERVICE_KEY` is a secret too. Never print it, and never pass it to another command.
- Never put a secret in the arguments of a command. `add` and `set` read it from the standard input.
- Check the exit code of every command, and stop on a code that the table below tells you to stop on.
- Use `--json` when you need more than one field. An error with `--json` is `{"error", "message"}` on the standard error.

## Commands

An entry is named `<site>/<name>`.

| Task | Command |
|------|---------|
| See if the server is locked | `kessl status` prints `locked` or `unlocked` as its first field. A tab and the time until the idle lock can follow, and the command `kessl status \| cut -f1` gives the first field alone. |
| List the entries of a site | `kessl ls example.com` prints `<site>/<name>`, the kind, and the id, with tabs between |
| Read a secret | `kessl show example.com/alice` |
| Read every field, such as the username | `kessl show example.com/alice --json` |
| Store a new password | `kessl gen \| kessl add example.com/alice --username alice` prints the id |
| Store another kind | `printf %s "$text" \| kessl add example.com/todo --kind note`. The kinds are `password`, `note`, `api_key`, `totp`, `hotp`, `seed`, and `passkey`. |
| Store a full secret | `kessl add example.com/otp --json` with the JSON of the secret on the standard input |
| Replace a secret | `kessl gen \| kessl set example.com/alice` |
| Remove an entry | `kessl rm example.com/alice` |
| Get a login code | `kessl code example.com/otp` for a `totp` or `hotp` entry |
| Get a derived key | `kessl derive example.com/seed <context> --length 32` prints hex. The same context always gives the same key. |
| Make a random secret | `kessl gen`, with `--recipe characters`, `pronounceable`, `mask`, `phrase`, `bip39`, or `uuid`. Run `kessl gen --help` for the flags of each recipe. |
| See which vault you use | `kessl vault` prints the vault name and where it comes from |

## With a service key

When the variable `KESSL_SERVICE_KEY` is set, `kessl` sends that service key and needs no owner. The commands for entries work while the server is locked, and no command prompts.

- `kessl status` can print `locked`. Continue: a service key does not need an unlocked server.
- A service key with the access `read` gives `status`, `ls`, `show`, `code`, `derive`, and `gen`. The access `write` adds `add`, `set`, and `rm`.
- Do not run `kessl lock`, `kessl unlock`, or `kessl service-key`. A service key gives none of them, and each one fails with the exit code `6`.

## Exit codes

| Code | Meaning | What to do |
|------|---------|------------|
| `0` | Done | Continue |
| `1` | Another failure, such as an entry of the wrong kind | Read the error and fix the command |
| `2` | Wrong arguments, or no secret on the standard input | Fix the command |
| `3` | No such entry | Run `kessl ls <site>` to see the names |
| `4` | More than one entry of the site has the name | The error lists the ids. Use `<site>/<id>`. |
| `5` | The server is locked, it showed no prompt or its owner gave the prompt no PIN, and you have no service key. It locks itself after its idle time with no use of an entry, so this code can come in the middle of a task. | Stop and ask the user. Do not run `kessl unlock` unless the user asked for it. |
| `6` | This client is not paired with the server, or the owner removed it. With a service key: the owner removed it, or its access does not give the command. | Stop and ask the user. Do not run `kessl pair` unless the user gave you a pairing URL for it. |
| `7` | No server answers, or the client has no runtime folder for the socket | Stop and ask the user to start `kessl-server run` |

## Which vault

The vault comes from `--vault`, then the variable `KESSL_VAULT`, then a file `.kessl` in the current folder or a folder above it, then `default`. Run `kessl vault` before you store a secret in a project that you do not know. Do not create or change a `.kessl` file unless the user asked for it.
