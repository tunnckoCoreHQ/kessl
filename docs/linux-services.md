# The server and the bridge as systemd user services

The two units of `contrib/systemd/` start the server and the bridge with the session of the user, and start them again after a failure. They have the settings of the NixOS module in `nix/module.nix`, and they run the binary `kessl` in `~/.local/bin`: see [linux-server.md](linux-server.md). The bridge also needs the access of [linux-bridge.md](linux-bridge.md).

## Files

| File | Where it goes | What it runs |
|------|---------------|--------------|
| `contrib/systemd/kessl-server.service` | `~/.config/systemd/user/kessl-server.service` | `%h/.local/bin/kessl server run` |
| `contrib/systemd/kessl-bridge.service` | `~/.config/systemd/user/kessl-bridge.service` | `%h/.local/bin/kessl bridge`, after the server |

Both units have `Restart=on-failure`, `RestartSec=5s`, and `WantedBy=default.target`.

## Install

The service has no terminal to ask for a PIN, so it makes no vault. Make the vault first, in a terminal:

```sh
kessl server init
```

Then install and start the two units:

```sh
mkdir -p ~/.config/systemd/user
for unit in kessl-server kessl-bridge; do
  curl -fsSL -o ~/.config/systemd/user/$unit.service \
    "https://raw.githubusercontent.com/tunnckoCoreHQ/kessl/master/contrib/systemd/$unit.service"
done
systemctl --user daemon-reload
systemctl --user enable --now kessl-server.service kessl-bridge.service
kessl unlock
```

For the server alone, install and enable only `kessl-server.service`.

## Commands

| Command | What it does |
|---------|--------------|
| `systemctl --user status kessl-server kessl-bridge` | The state of the two services |
| `journalctl --user -u kessl-server -u kessl-bridge` | Their logs |
| `kessl unlock` | Unlocks the server after each start of the service, and after the idle lock |
| `systemctl --user restart kessl-server` | Starts the server again. It starts locked. |
| `systemctl --user disable --now kessl-server kessl-bridge` | Stops the two services, and starts them no more with the session |

## Settings

- The services give no vault name and no address, so they use the vault `default` and its socket, `$XDG_RUNTIME_DIR/kessl/default.sock`. systemd sets `XDG_RUNTIME_DIR` for a user service.
- The idle time is the setting `lock-after`, as the option `programs.kessl.lockAfter` of the NixOS module. A drop-in file gives it to the service:

  ```sh
  mkdir -p ~/.config/systemd/user/kessl-server.service.d
  printf '[Service]\nEnvironment=KESSL_LOCK_AFTER=30m\n' > ~/.config/systemd/user/kessl-server.service.d/lock-after.conf
  systemctl --user daemon-reload
  systemctl --user restart kessl-server
  ```

- The server finds `systemd-creds` and `pinentry` on the `PATH` of the user manager. A pinentry program with a window needs `WAYLAND_DISPLAY` or `DISPLAY` there too: `systemctl --user show-environment` lists them, and `systemctl --user import-environment WAYLAND_DISPLAY DISPLAY` gives them from a shell of the session, before `systemctl --user restart kessl-server`. The NixOS module gives the server no pinentry program.
- A binary in another folder takes a drop-in file with an empty `ExecStart=` line, then `ExecStart=` with the new path.

The page [settings.md](settings.md) gives every setting and its variable.
