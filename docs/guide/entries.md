---
description: Store, read, change, and remove secrets with the CLI, in pipes.
---

# Store and read secrets

The CLI reads a secret from its standard input and writes a value to its standard output alone, so every command works in a pipe. A secret never needs to be an argument of a command.

```sh
kessl gen --length 32 | kessl add example.com/alice --username alice
kessl show example.com/alice                    # the password
kessl ls example.com                            # example.com/alice  password  <id>
kessl set example.com/alice < new-password.txt
kessl rm example.com/alice
```

## The name of an entry

An entry is named `<site>/<name>`, such as `example.com/alice`. A site can hold several entries with one name. Then a command fails, lists their ids, and `<site>/<id>` picks one.

## Kinds

The flag `--kind` of `kessl add` picks the kind, and `password` is the default. The other kinds are `note`, `api_key`, `totp`, `hotp`, `seed`, and `passkey`.

```sh
echo "a note" | kessl add example.com/todo --kind note
echo "JBSWY3DPEHPK3PXP" | kessl add example.com/otp --kind totp
kessl code example.com/otp                      # 123456
kessl derive example.com/seed ssh --length 32   # a derived key, as hex
```

A passkey comes from a login in a browser, through the [bridge](bridge.md). The CLI lists it and removes it, and the server never gives its private key. The page [Kinds](../reference/kinds.md) gives what each kind holds.

## New secrets

The command `kessl gen` makes a random secret and stores nothing. The flag `--recipe` picks what it makes, and `characters` is the default.

```sh
kessl gen                                       # 20 characters
kessl gen --recipe phrase --words 6             # six words of the EFF list
kessl gen | kessl add example.com/bob           # a new password, stored
```

An empty standard input stops `kessl add`, so a `kessl gen` that fails stores no entry.

## Output for scripts

Every command but `kessl server` and `kessl bridge` takes `--json`. Then the answer is JSON on the standard output, and an error is the JSON `{"error", "message"}` on the standard error. Each kind of failure has its own [exit code](../reference/exit-codes.md). The page [Commands](../reference/commands.md) gives every command and its flags.
