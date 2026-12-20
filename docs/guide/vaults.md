---
description: Keep more than one vault on one machine, and pick a vault for each folder.
---

# Vaults

Every vault has a vault name, and one server serves one vault. A vault that gets no name has the name `default`. Each vault has its own folders, socket, server key, recovery key, PIN, and paired clients.

## A second vault

Give the vault name to the server, to the bridge, and to the CLI:

```sh
kessl server run --vault work
kessl bridge --vault work
kessl --vault work ls
```

Each server listens on the socket of its vault, `$XDG_RUNTIME_DIR/kessl/<vault>.sock`, so the vault name alone finds the server. A second server of the same vault name stops with an error. The bridge of the vault `work` makes the security key `kessl (work)`.

A vault name has from 1 to 64 characters: lowercase letters, digits, `-`, and `_`.

## A vault for each folder

A file `.kessl` with a vault name on its first line picks the vault of the CLI in that folder and in every folder below it. So a project can keep its secrets in the vault `work`:

```sh
echo work > ~/projects/acme/.kessl
cd ~/projects/acme && kessl vault               # work  the file /home/alice/projects/acme/.kessl
```

The CLI takes the vault name from `--vault`, then the variable `KESSL_VAULT`, then the nearest file `.kessl` from the current folder upward, then `default`. Only the client commands read the file `.kessl`. The commands `kessl server` and `kessl bridge` take only `--vault` or `KESSL_VAULT`.
