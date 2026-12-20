# Linux without Nix

This page says how to set up kessl on a Linux machine with no Nix, such as Debian, Ubuntu, Fedora, or Arch. On NixOS, the module of [nix.md](nix.md) does steps 1, 2, 3, and 5. The steps come in the order that a new machine needs them. When a command is not the same on each distribution, the step gives one for Debian and Ubuntu, one for Fedora, and one for Arch.

## What the machine needs

| What | Why | How to see it |
|------|-----|---------------|
| Linux on x86_64 or arm64 | A release has binaries for these two | `uname -m` |
| glibc 2.39 or newer | The binaries of a release need it | `ldd --version` |
| systemd 256 or newer | The server seals the server key with `systemd-creds --user`, which came in systemd 256 | `systemctl --version` |
| A TPM 2.0 | `systemd-creds` binds the sealed server key to it | Step 4 |

## 1. Install the binaries

These commands put the three binaries of the latest release in `~/.local/bin`: `kessl-server`, `kessl-bridge`, and the client `kessl`.

```sh
mkdir -p ~/.local/bin
curl -fsSL "https://github.com/tunnckoCoreHQ/kessl/releases/latest/download/kessl-$(uname -m)-unknown-linux-gnu.tar.gz" \
  | tar -xz -C ~/.local/bin kessl kessl-server kessl-bridge
```

The server `kessl-server` holds the vault. The bridge `kessl-bridge` shows the computer a security key. The client `kessl` runs the commands of the shell. The user services of step 5 run the server and the bridge from `~/.local/bin`. To run the binaries by name in a shell, that folder must be in `PATH`: then `command -v kessl` prints the path of the client.

## 2. Load the module `uhid` at every boot

The bridge makes its security key on `/dev/uhid`, and the kernel module `uhid` makes that device. This command is the same on each distribution:

```sh
echo uhid | sudo tee /etc/modules-load.d/kessl.conf
```

At each boot, `systemd-modules-load` loads the modules that the files in `/etc/modules-load.d/` name.

## 3. Give the user access to `/dev/uhid`

The bridge runs as the user, and it needs read and write access to `/dev/uhid`. A udev rule gives the device to the group `fido`, and the user joins that group. These commands are the same on each distribution:

```sh
sudo groupadd --force --system fido
sudo usermod --append --groups fido "$USER"
echo 'KERNEL=="uhid", GROUP="fido", MODE="0660"' | sudo tee /etc/udev/rules.d/70-kessl-uhid.rules
```

- `groupadd --force --system fido` makes the system group `fido`. It does nothing when the group is there already.
- `usermod --append --groups fido "$USER"` adds the user to the group and keeps the other groups of the user.
- The rule gives `/dev/uhid` to the group `fido`, with read and write access for the group.

The group and the rule are the same as in the NixOS module of kessl and in the module `programs.passless` of nixpkgs, so kessl and passless work on one machine.

Then restart the machine. After the restart, the module is loaded, the rule applies to `/dev/uhid`, and the user and its services are in the group `fido`. The command `id -nG` names `fido`, and the line of `ls -l /dev/uhid` starts with `crw-rw----` and names the group `fido`.

## 4. Make sure that `systemd-creds` and a pinentry program are there

### `systemd-creds` and the TPM

The package `systemd` of each distribution has `systemd-creds`. The server runs `systemd-creds --user encrypt` to seal the server key and `systemd-creds --user decrypt` to unseal it. This command does the same with a short text, and it prints `kessl` when it works:

```sh
echo kessl | systemd-creds --user encrypt --name=kessl-check - - | systemd-creds --user decrypt --name=kessl-check - -
```

`systemd-creds` uses the TPM through the TPM2 libraries. This command, from systemd 257, prints `yes` when systemd can use the TPM:

```sh
systemd-analyze has-tpm2
```

A line `-libraries` in its output means that the libraries are not there. These commands install them:

```sh
sudo apt install libtss2-esys-3.0.2-0t64 libtss2-mu-4.0.1-0t64 libtss2-rc0t64   # Debian and Ubuntu
sudo dnf install tpm2-tss                                                       # Fedora
sudo pacman -S tpm2-tss                                                         # Arch
```

### A pinentry program

When a request needs an entry and the server is locked, the server shows its prompt for the PIN with a pinentry program. A text program, such as `pinentry-curses`, asks in the terminal that started it, and systemd starts the server with none. So use a program that opens its own window: `pinentry-gnome3` on GNOME, or `pinentry-qt` on KDE Plasma.

| Distribution | GNOME | KDE Plasma |
|--------------|-------|------------|
| Debian and Ubuntu | `sudo apt install pinentry-gnome3` | `sudo apt install pinentry-qt` |
| Fedora | `sudo dnf install pinentry-gnome3` | `sudo dnf install pinentry-qt` |
| Arch | `sudo pacman -S pinentry gcr` | `sudo pacman -S pinentry kguiaddons kwindowsystem` |

On Arch, the package `pinentry` holds every pinentry program. The window of `pinentry-gnome3` needs `gcr`, and the window of `pinentry-qt` needs `kguiaddons` and `kwindowsystem`.

Then give the name of that program to the setting `pinentry`, in the config file of the vault `default`:

```sh
mkdir -p ~/.config/kessl/default
echo 'pinentry = "pinentry-gnome3"' >> ~/.config/kessl/default/config.toml
```

With no value, the setting is `pinentry`. On Fedora and on Arch, `/usr/bin/pinentry` is a script that picks a program from the variables of the desktop, such as `DISPLAY` and `WAYLAND_DISPLAY`. A user service that started before the desktop set them has none of them, so the script picks `pinentry-curses` or `pinentry-tty`, the text programs. See [settings.md](settings.md) for the config file.

## 5. Start the server and the bridge as user services

The folder [`contrib/systemd/`](../contrib/systemd/) of this repo has two systemd user units. They have the same settings as the services of the NixOS module.

```sh
mkdir -p ~/.config/systemd/user
curl -fsSL --output-dir ~/.config/systemd/user \
  -O https://raw.githubusercontent.com/tunnckoCoreHQ/kessl/master/contrib/systemd/kessl-server.service \
  -O https://raw.githubusercontent.com/tunnckoCoreHQ/kessl/master/contrib/systemd/kessl-bridge.service
systemctl --user daemon-reload
systemctl --user enable kessl-server kessl-bridge
```

- `curl` copies the two units into `~/.config/systemd/user/`, the folder of the user units of the user.
- `systemctl --user daemon-reload` makes the systemd user manager read them.
- `systemctl --user enable` starts the two services at each login of the user. It starts nothing now, because the server needs a vault first.

| Unit | What it does |
|------|--------------|
| `kessl-server.service` | It runs `~/.local/bin/kessl-server run`. When it fails, it starts again after 5 seconds. |
| `kessl-bridge.service` | It runs `~/.local/bin/kessl-bridge`, after the server. With no flags, the bridge pairs itself over the socket of the vault on its first start, with the access `sign`, so it holds no client token of the access `full`. When it fails, it starts again after 5 seconds. |

The two services give no vault name and no address, so they use the vault with the vault name `default`. The server listens on the socket of that vault, `$XDG_RUNTIME_DIR/kessl/default.sock`, and the bridge and the client `kessl` connect to it. systemd sets `XDG_RUNTIME_DIR` for a user service.

The setting `lock-after` sets the idle time of the server, such as `lock-after = "30m"` in the config file, and `"never"` turns the idle lock off. With no value, the server locks itself after 10 minutes with no use of an entry.

## 6. The first start

The service cannot ask for a new PIN, because systemd starts the server with no terminal. So make the vault by hand first, in a terminal:

```sh
kessl-server init
```

The command asks for a new PIN twice and prints the recovery key. Keep the recovery key offline, because kessl does not show it again. Then start the two services, and look at them:

```sh
systemctl --user start kessl-server kessl-bridge
systemctl --user status kessl-server kessl-bridge
```

The server starts locked. When a login in a browser or a command of the client needs an entry, the server shows its prompt in a window of the pinentry program. The command `kessl unlock` also asks for the PIN, in the terminal, and unlocks the server. The client `kessl` pairs itself over the socket on its first request, with the access `full`.

After each later login, the two services start by themselves, and the server starts locked.

The pinentry program gets the variables of the server. `pinentry-gnome3` needs `DBUS_SESSION_BUS_ADDRESS`, and `pinentry-qt` needs `WAYLAND_DISPLAY` or `DISPLAY`. When no window comes, the command `systemctl --user show-environment` prints the variables that a new service gets. When they are there, `systemctl --user restart kessl-server` starts a server with them. The command `journalctl --user -u kessl-server` shows what the server printed.
