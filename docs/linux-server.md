# The server and the client on Linux

The server `kessl server` holds the vault, and the client `kessl` asks it from the shell. On Linux with no Nix, both run from the binary `kessl` of a GitHub release. The page [nix.md](nix.md) covers NixOS.

## What the machine needs

- Linux x86_64 or arm64, with glibc 2.39 or newer.
- systemd 256 or newer, for `systemd-creds --user`, which seals the server key.
- A TPM 2.0, and the libraries `libtss2-esys.so.0`, `libtss2-rc.so.0`, `libtss2-mu.so.0`, and `libtss2-tcti-device.so.0`.
- A pinentry program, for the prompt of a locked server and of each new service key. With none, `kessl unlock` unlocks the server, and `kessl service-key add` asks for the PIN in its terminal.

```sh
ldd --version | head -1                  # 2.39 or newer
systemctl --version | head -1            # systemd 256 or newer
systemd-analyze has-tpm2                 # yes, and +libraries
echo ok | systemd-creds --user encrypt --name=check - - | systemd-creds --user decrypt --name=check - -   # ok
```

## Distributions

| Distribution | Packages for the TPM and the prompt |
|--------------|-------------------------------------|
| Debian 13, Ubuntu 26.04 | `sudo apt install libtss2-esys-3.0.2-0t64 libtss2-rc0t64 libtss2-mu-4.0.1-0t64 libtss2-tcti-device0t64 pinentry-gnome3` |
| Fedora | `sudo dnf install tpm2-tss pinentry-gnome3` |
| Arch | `sudo pacman -S tpm2-tss pinentry gcr` |
| Ubuntu 24.04 | No server: its systemd 255 has no `systemd-creds --user`. The client and the bridge run. |

- On KDE, the prompt is `pinentry-qt` on Debian, Ubuntu, and Fedora, and `kguiaddons kwindowsystem` in place of `gcr` on Arch.
- The server runs the program `pinentry` on its `PATH`. Debian and Ubuntu pick it with `sudo update-alternatives --config pinentry`. Fedora and Arch give a script that picks one of the installed programs. The setting `pinentry` names one program in its place, such as `kessl server run --pinentry /usr/bin/pinentry-gnome3`.

## Install

```sh
mkdir -p ~/.local/bin
curl -fsSL "https://github.com/tunnckoCoreHQ/kessl/releases/latest/download/kessl-$(uname -m)-unknown-linux-gnu.tar.gz" \
  | tar -xz -C ~/.local/bin kessl
command -v kessl                         # in ~/.local/bin, else add it to PATH
```

- The nightly is at `releases/download/nightly/` in place of `releases/latest/download/`. It always exists, and `latest` exists from the first stable release on.
- A release has the binary for `x86_64` and `aarch64`, the names that `uname -m` prints. It has every cargo feature, so it runs `kessl server` and `kessl bridge`.

## Commands

| Command | What it does |
|---------|--------------|
| `kessl server init` | Makes the vault: asks for a new PIN twice, and prints the recovery key once on the standard output |
| `kessl server run` | Listens on the socket of the vault. With no vault, it makes one first, as `init` does, and starts unlocked. A server with a vault starts locked. |
| `kessl unlock` | Asks for the PIN and unlocks the server |
| `kessl lock` | Locks the server |
| `kessl status` | Prints `locked` or `unlocked`, and the time to the idle lock |
| `kessl clients` | Lists the clients of the server |

The client pairs itself over the socket on its first command, with the access `full`. A client on another machine pairs with a pairing URL: see [cli.md](cli.md#pairing-and-the-clients). The page [settings.md](settings.md) gives every flag and variable.

## Files and paths

| Path | What it holds |
|------|---------------|
| `~/.local/bin/` | The binary `kessl`. It runs the server as `kessl server` and the bridge as `kessl bridge`. |
| `$XDG_CONFIG_HOME/kessl/<vault>/server.key` | The server key, sealed by `systemd-creds --user` |
| `$XDG_CONFIG_HOME/kessl/<vault>/config.toml` | The config file, when you make one |
| `$XDG_DATA_HOME/kessl/<vault>/` | The storage: the folders `vault` and `clients` |
| `$XDG_RUNTIME_DIR/kessl/<vault>.sock` | The socket, and `<vault>.lock` beside it |
| `$XDG_CONFIG_HOME/kessl-client/<vault>/kessl.json` | The pairing of the client |

- `<vault>` is the vault name, `default` with no `--vault`.
- With no `XDG_CONFIG_HOME` and no `XDG_DATA_HOME`, the folders are `~/.config` and `~/.local/share`.
- The server and the bridge as systemd user services: see [linux-services.md](linux-services.md).
