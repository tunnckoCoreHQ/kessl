# Nix

This page says how to build kessl with Nix and how to run it on NixOS.

## The flake

The file `flake.nix` gives the package `kessl` for `x86_64-linux` and `aarch64-linux`. It holds the binary `kessl` with the cargo features `server`, `passkey`, and `bridge`, so it runs the server as `kessl server` and the bridge as `kessl bridge`, and it is under the AGPL 3.0 as a whole.

```sh
nix build .#kessl
nix run .#kessl -- server --help
```

- The file `nix/package.nix` builds the binary of `kessl-cli` from `Cargo.lock`. It builds with `--bins`, because the library of the server is also a `cdylib` for the Worker. Without the flag, cargo puts that shared library beside the binary, and the package gets it in `lib/`. It runs no tests, because CI runs them, and it builds the server without the cargo feature `s3`.
- The input `nixpkgs` is `nixos-unstable`. The workspace needs Rust 1.95 or newer, and `nixos-26.05` has exactly 1.95.0.

## The NixOS module

The output `nixosModules.default` is the file `nix/module.nix`. Add the flake as an input, add the module to the modules of the system, and set two options.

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

| What the module sets | Why |
|----------------------|-----|
| The group `fido`, with every user of `programs.kessl.users` | The group that has access to `/dev/uhid` |
| The udev rule `KERNEL=="uhid", GROUP="fido", MODE="0660"` | The bridge needs read and write access to `/dev/uhid` |
| The kernel module `uhid` | It makes `/dev/uhid` |
| The systemd user service `kessl-server` | It runs `kessl server run`, with the `systemd-creds` of the system on its path. Its path holds no pinentry program, so this server shows no prompt for the PIN: `kessl unlock` gives it, and `kessl service-key add` asks for it in its terminal. |
| The systemd user service `kessl-bridge` | It runs `kessl bridge`, after the server. With no flags, the bridge pairs itself over the socket of the vault on its first start, with the access `sign`, so it holds no client token of the access `full`. |
| The binary `kessl` on the path of every user of `programs.kessl.users` | For `kessl server init`, and for the client `kessl` |

The module makes no vault. After the first switch to the new configuration:

1. Log out and log in again, so the user is in the group `fido`.
2. Run `kessl server init`, give a new PIN twice, and keep the recovery key offline. The client `kessl` and the bridge pair themselves over the socket on their first request, so they need no step. The service has no terminal to ask for a PIN, so it makes no vault itself: until the `init`, it stops with one line that says to run `kessl server init`.
3. Run `kessl unlock` and give the PIN after each start of the service, because a server starts locked. Run it again after the idle time, because the server locks itself after 10 minutes with no use of an entry.
4. Look at the two services with `systemctl --user status kessl-server kessl-bridge`. A service that fails starts again after 5 seconds, so the two services need no start by hand after the `init`.

The two services give no vault name and no address, so they use the vault with the vault name `default`. The server listens on the socket of that vault, `$XDG_RUNTIME_DIR/kessl/default.sock`, and on no TCP address, unless the file `config.toml` in the folder of that vault gives one in `listen`. The bridge and the client `kessl` of the same user connect to that socket. systemd sets `XDG_RUNTIME_DIR` for a user service. See [settings.md](settings.md).

The option `programs.kessl.lockAfter` sets the idle time of the server, such as `"30m"` or `"8h"`, and `"never"` turns the idle lock off. It gives the flag `--lock-after` to `kessl server run`. With `null`, which is the default, the service has no such flag, and the server takes its own default of 10 minutes.

The module takes the two packages from this flake, so it builds them with the `nixpkgs` of this flake and not with the one of the system.

The group and the udev rule are the same as in the module `programs.passless` of nixpkgs, so the two modules work on one machine.
