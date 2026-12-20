---
description: Run the server and the bridge on NixOS with the module of the flake.
---

# NixOS

The flake of the repo gives the package `kessl` and the NixOS module `nixosModules.default`. The module runs the server and the bridge as systemd user services, and it gives the bridge its access to `/dev/uhid`.

```nix
{
  inputs.kessl.url = "github:tunnckoCoreHQ/kessl";

  outputs = { nixpkgs, kessl, ... }: {
    nixosConfigurations.machine = nixpkgs.lib.nixosSystem {
      modules = [
        kessl.nixosModules.default
        {
          programs.kessl = {
            enable = true;
            users = [ "alice" ];
          };
        }
      ];
    };
  };
}
```

| Option | What it does |
| --- | --- |
| `programs.kessl.enable` | Turns the module on |
| `programs.kessl.users` | The users that run kessl. Each one gets the binary `kessl` and joins the group `fido`. |
| `programs.kessl.lockAfter` | The idle time of the server, such as `"30m"` or `"8h"`, or `"never"`. With `null`, the default, the server takes its own 10 minutes. |

## What the module sets

- The kernel module `uhid`, and the udev rule that gives `/dev/uhid` to the group `fido`. The module `programs.passless` of nixpkgs uses the same group and rule, so the two work on one machine.
- The user service `kessl-server`, which runs `kessl server run` with the `systemd-creds` of the system. Its path holds no pinentry program, so it shows no prompt, and `kessl unlock` gives the PIN.
- The user service `kessl-bridge`, which runs `kessl bridge` after the server. The bridge pairs itself over the socket with the access `sign` on its first start.

The services use the vault `default` and its socket. The module builds the package with the `nixpkgs` of the flake, not with the one of the system.

## After the first switch

1. Log out and log in again, so that the user is in the group `fido`.
2. Run `kessl server init`, give a new PIN twice, and keep the recovery key offline. Until then, the service stops with one line that says to run it.
3. Run `kessl unlock` after each start of the service and after each idle lock.
4. Look at the services with `systemctl --user status kessl-server kessl-bridge`. A service that fails starts again after 5 seconds.
