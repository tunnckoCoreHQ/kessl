# Documentation Index

This folder holds the documents for people who run kessl and for their agents. How kessl is built, and why, is in the knowledge base in [lat.md](../lat.md/lat.md).

| Document | Description |
|----------|-------------|
| [cli.md](cli.md) | The client `kessl`: the commands, the exit codes, and which vault, server, and client token it uses |
| [settings.md](settings.md) | Every setting of the server, the bridge, and the client: its names, the four places that give its value, the config file, and the command `kessl settings` |
| [api.md](api.md) | The HTTP API of the server: the routes, the answers, the recipes, and the error codes |
| [nix.md](nix.md) | The flake with its two packages, and the NixOS module |
| [linux-server.md](linux-server.md) | The server and the client on Linux with no Nix: what the machine needs, the packages of each distribution, the release binaries, the commands, and the files |
| [linux-bridge.md](linux-bridge.md) | The bridge on Linux with no Nix: the access that its security key needs, and its commands |
| [linux-services.md](linux-services.md) | The server and the bridge as systemd user services, with the units of `contrib/systemd/` |
| [workers.md](workers.md) | How someone deploys the server and its vault to their own Cloudflare account |
| [skills/kessl/SKILL.md](skills/kessl/SKILL.md) | The skill for an agent that uses kessl |
| [GLOSSARY.md](../GLOSSARY.md) | The terms |
