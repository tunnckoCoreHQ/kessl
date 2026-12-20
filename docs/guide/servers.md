---
description: Keep one vault on two servers, each with its own server key, in one storage or in two.
---

# Two servers

Two servers can hold one vault, such as one on your laptop and one on a machine that is always on. Each server has its own server key, with a slot in every file. The two share one storage, or each keeps a storage of its own and a copy makes the two hold the same files.

## Add a server

The new server makes its server key, and a server that holds the vault gives that key a slot in every file:

```sh
# On the new server: it asks for a new PIN and prints the recipient of its server key.
kessl server join > second.recipient

# On a server that holds the vault: it asks for its PIN and writes every file again.
kessl server add-server "$(cat second.recipient)"

# On the new server, with the storage that both servers use.
kessl server run --store s3://bucket/kessl
```

- Whoever changes the recipient on its way gets a slot in every file. Carry it over a channel that you trust.
- The server of the vault can run during `add-server`, and it needs no restart.
- The two servers share the paired clients through the storage, so a client of one is a client of the other.
- A storage with the S3 API takes its settings from the `AWS_*` variables. The binary of a release has it, and a build from source needs the cargo feature `kessl-server/s3`.

## Copy between two storages

Each server can keep the vault in a storage of its own, such as a folder on your laptop and a bucket with the S3 API. The command `copy` makes the two storages hold the same files, both ways:

```sh
kessl server copy s3://kessl-vault
```

- A storage with no vault gets the vault, with the recipients of this one.
- The two storages must list the same recipients, else the copy stops and changes nothing. Run `join` and `add-server` before the first copy, or `add-server --store <url>` for the other storage.
- Of two files of one entry, the one with the later time inside wins, and a delete mark wins over an older entry. So the clocks of the two servers decide.
- The copy moves passkeys too. It moves no service key, because a service key belongs to the server that made it.
- The copy runs once and prints how many files went each way. Run it again, such as from a timer, to keep the two storages the same.
