---
description: Keep a vault on your Linux machine, with the server key sealed to its TPM and a PIN.
---

# Run a server on Linux

The CLI runs a server on a Linux machine with the commands `kessl server`, from its optional part `server`. The server seals its server key with a PIN and the TPM of the machine, and it listens on a socket that only your account can open.

## What the machine needs

- Linux x86_64 or arm64, with glibc 2.39 or newer.
- systemd 256 or newer, for `systemd-creds --user`, which seals the server key.
- A TPM 2.0, and the libraries `libtss2-esys.so.0`, `libtss2-rc.so.0`, `libtss2-mu.so.0`, and `libtss2-tcti-device.so.0`.
- A pinentry program, for the prompt of a locked server. It is optional, and with none, `kessl unlock` gives the PIN.

```sh
ldd --version | head -1                  # 2.39 or newer
systemctl --version | head -1            # systemd 256 or newer
systemd-analyze has-tpm2                 # yes, and +libraries
echo ok | systemd-creds --user encrypt --name=check - - | systemd-creds --user decrypt --name=check - -   # ok
```

| Distribution | Packages for the TPM and the prompt |
| --- | --- |
| Debian 13, Ubuntu 26.04 | `sudo apt install libtss2-esys-3.0.2-0t64 libtss2-rc0t64 libtss2-mu-4.0.1-0t64 libtss2-tcti-device0t64 pinentry-gnome3` |
| Fedora | `sudo dnf install tpm2-tss pinentry-gnome3` |
| Arch | `sudo pacman -S tpm2-tss pinentry gcr` |
| Ubuntu 24.04 | No server, because its systemd 255 has no `systemd-creds --user`. The CLI and the bridge run. |

On KDE, the prompt is `pinentry-qt` on Debian, Ubuntu, and Fedora, and `kguiaddons kwindowsystem` in place of `gcr` on Arch. The server runs the program `pinentry` of the `PATH`. Debian and Ubuntu pick that program with `sudo update-alternatives --config pinentry`. The setting `pinentry` names another one, such as `--pinentry /usr/bin/pinentry-gnome3`.

## The first start

```sh
kessl server run
```

The first start makes the vault. The command asks for a new PIN twice, prints the recovery key, and listens on the socket of the vault, unlocked. It stops on Ctrl-C.

```text
$ kessl server run
New PIN:
New PIN again:
AGE-SECRET-KEY-PQ-1...
This is the recovery key. Keep it offline: kessl does not show it again.
kessl server: listening on /run/user/1000/kessl/default.sock
```

- The PIN is any text of 4 characters or more. You give it each time you unlock the server.
- The recovery key is the text that starts with `AGE-SECRET-KEY-PQ-1`. It opens every entry with `age` alone, when no server can. Keep it offline, because kessl shows it only once. It goes to the standard output, and every other line goes to the standard error.

The CLI and the bridge of the same account pair themselves over the socket on their first request, so they need no step. Every later start is locked, and the page [Lock and unlock](lock.md) says what happens then.

## A server with no terminal

A service has no terminal to ask for a PIN, so make the vault by hand first:

```sh
kessl server init
```

The command does what the first start does, and it does not listen. It stops with an error when the vault exists. After it, the service runs `kessl server run`, which starts locked. When `kessl server run` finds no vault and no way to get a PIN, it stops with one line that says to run `kessl server init`.

## Files

| Path | What it holds |
| --- | --- |
| `$XDG_CONFIG_HOME/kessl/<vault>/server.key` | The server key, encrypted with the PIN and sealed by `systemd-creds --user` |
| `$XDG_CONFIG_HOME/kessl/<vault>/config.toml` | The config file, when you make one |
| `$XDG_DATA_HOME/kessl/<vault>/` | The storage: the entries, the service keys, and the paired clients |
| `$XDG_RUNTIME_DIR/kessl/<vault>.sock` | The socket, with the lock file `<vault>.lock` beside it |
| `$XDG_CONFIG_HOME/kessl-client/<vault>/` | The pairings of the CLI and of the bridge |

The `<vault>` is the vault name, `default` when you give none. With no `XDG_CONFIG_HOME` and no `XDG_DATA_HOME`, the folders are `~/.config` and `~/.local/share`. The page [Settings](../reference/settings.md) gives the flags that move them.
