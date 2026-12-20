---
description: Give a server a new server key with the recovery key or the PIN, or give the vault a new PIN.
---

# A new server key

A server gets a new server key in the slot of its old one, in every file of the vault. The old server key then opens nothing, and the slots of the recovery key and of the other servers stay. Stop the server of the vault first, and start it again after.

```sh
# The machine or its TPM is gone, or you lost the PIN: the recovery key opens the vault.
kessl server recover

# The server key may have leaked, or it is time for a new one: the PIN opens it.
kessl server rotate
```

- The command `recover` asks for the recovery key and for a new PIN twice. Use it on a new machine with the vault and no server key, or on a machine whose server key no longer opens.
- The command `rotate` asks for the PIN and for a new PIN twice.
- Both print the recipient of the new server key first, write every file of the vault again, and put a new `server.key` in the folder.
- The paired clients stay, because the storage keeps them. Remove a client whose client token leaked with `kessl clients rm`.
- The service keys of this server stop working, because each one holds the old server key. Make them again.
- A copy of the storage from before the command still opens with the old server key.

## More than one server

The recovery key does not know whose slot to replace. So in a vault with two servers, `recover` needs the recipient of the server key to replace:

```sh
kessl server recover --replace <recipient>
```

The command `join`, `recover`, or `rotate` printed that recipient when it made the key.

## A run that stops halfway

A run that stops halfway leaves every file open to the recovery key and to the other servers. Run `kessl server recover --replace` with the recipient that the run printed, and it finishes the work. A vault with one server needs no `--replace`.

## A new PIN

```sh
kessl server pin
```

The command asks for the PIN and for a new PIN twice, and it seals the same server key again. No file of the vault changes. It cannot remove the PIN. A server that runs takes the old PIN until it starts again.

## With no terminal

The recovery key comes from the standard input, the PIN from the variable `KESSL_PIN`, and the new PIN from the variable `KESSL_NEW_PIN`.
