# The bridge on Linux

The bridge shows the computer the passkeys of the vault as a security key, so a browser can log in with them. The client `kessl` runs it as the command `kessl bridge`. It makes the device on `/dev/uhid`, so it needs the kernel module `uhid` and read and write access to `/dev/uhid`. The binary `kessl` comes with the server: see [linux-server.md](linux-server.md#install).

## Access to `/dev/uhid`

Debian, Ubuntu, Fedora, and Arch take the same commands.

```sh
echo uhid | sudo tee /etc/modules-load.d/uhid.conf
echo 'KERNEL=="uhid", GROUP="fido", MODE="0660"' | sudo tee /etc/udev/rules.d/90-kessl-uhid.rules
sudo groupadd -f --system fido
sudo usermod -aG fido "$USER"
sudo udevadm control --reload
sudo modprobe uhid
sudo udevadm trigger --action=add --subsystem-match=misc --sysname-match=uhid
```

Log out and log in again, so the user is in the group `fido`.

```sh
ls -l /dev/uhid                          # crw-rw---- 1 root fido ... /dev/uhid
id -nG                                   # lists fido
```

| What | Why |
|------|-----|
| `/etc/modules-load.d/uhid.conf` | Loads the module `uhid` at each boot. The module makes `/dev/uhid`. |
| `/etc/udev/rules.d/90-kessl-uhid.rules` | Gives `/dev/uhid` to the group `fido`, with read and write access |
| The group `fido` | The group that has access to `/dev/uhid`. The NixOS module of [nix.md](nix.md) and the module `programs.passless` of nixpkgs use the same group and the same rule. |

## Commands

| Command | What it does |
|---------|--------------|
| `kessl bridge` | Makes the security key `kessl` for the vault `default`. On its first start, it pairs itself over the socket of the server of this machine, with the access `sign`. |
| `kessl bridge --vault work` | Makes the security key `kessl (work)` for the vault `work` |
| `kessl bridge pair <url>` | Pairs the bridge with a server on another machine, which runs with `--listen`. On that machine, `kessl clients add <name> --access sign --address <url of the server>` prints the pairing URL. |

The first start needs the server running, for the pairing. The bridge keeps its pairing in `$XDG_CONFIG_HOME/kessl-client/<vault>/kessl-bridge.json`, and `~/.config` stands for `$XDG_CONFIG_HOME` when it is not set. The bridge as a systemd user service: see [linux-services.md](linux-services.md).
