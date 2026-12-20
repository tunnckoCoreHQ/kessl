---
description: Start the server and the bridge with the session of the user, as systemd user services, on Linux with no Nix.
---

# systemd user services

The two units in `contrib/systemd/` start the server and the bridge with the session of the user, and start them again after a failure. They run the binary in `~/.local/bin`, as the page [Install](install.md) puts it there. On NixOS, the [module](nixos.md) gives the same two services.

| Unit | What it runs |
| --- | --- |
| `kessl-server.service` | `%h/.local/bin/kessl server run` |
| `kessl-bridge.service` | `%h/.local/bin/kessl bridge`, after the server |

Both units have `Restart=on-failure`, `RestartSec=5s`, and `WantedBy=default.target`.

## Install

A service has no terminal to ask for a PIN, so make the vault first, in a terminal:

```sh
kessl server init
```

Then install and start the units. Leave out `kessl-bridge` when you do not use the [bridge](bridge.md).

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

A server starts locked, so unlock it after each start of the service and after each idle lock.

| Command | What it does |
| --- | --- |
| `systemctl --user status kessl-server kessl-bridge` | Shows the state of the services |
| `journalctl --user -u kessl-server -u kessl-bridge` | Shows their logs |
| `systemctl --user restart kessl-server` | Starts the server again. It starts locked. |
| `systemctl --user disable --now kessl-server kessl-bridge` | Stops the services, and starts them no more with the session |

## Settings

The services give no vault name and no address, so they use the vault `default` and its socket. Give a setting to a service with a drop-in file and its variable, such as the idle time:

```sh
mkdir -p ~/.config/systemd/user/kessl-server.service.d
printf '[Service]\nEnvironment=KESSL_LOCK_AFTER=30m\n' > ~/.config/systemd/user/kessl-server.service.d/lock-after.conf
systemctl --user daemon-reload
systemctl --user restart kessl-server
```

The server finds `systemd-creds` and `pinentry` on the `PATH` of the user manager. A pinentry program with a window needs `WAYLAND_DISPLAY` or `DISPLAY` there too. The command `systemctl --user import-environment WAYLAND_DISPLAY DISPLAY` gives them from a shell of the session, before you start the server again.

A binary in another folder takes a drop-in file with an empty `ExecStart=` line, then `ExecStart=` with the new path.
