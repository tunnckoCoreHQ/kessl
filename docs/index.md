# Documentation Index

This folder holds the documentation of kessl for agents and people. Start with `overview.md`, then pick the page that fits the task.

## Reading Order for New Agents

1. **[overview.md](overview.md)**: what kessl is, the stack, and the entry points
2. **[structure.md](structure.md)**: where each thing lives in the repo
3. **[architecture.md](architecture.md)**: what each crate owns, how a request flows, and the contracts between the crates

## All Documentation

| Document | Description |
|----------|-------------|
| [overview.md](overview.md) | The purpose, the stack, the key concepts, and the entry points |
| [structure.md](structure.md) | The directory tree, the key files, and the module boundaries |
| [architecture.md](architecture.md) | The storage layout, the kinds, the data flow, the bridge contract, what a browser sees, and the server on a machine |
| [api.md](api.md) | The HTTP API of the server: the routes, the answers, the recipes, and the error codes |
| [cli.md](cli.md) | The client `kessl`: the commands, the exit codes, and which vault, server, and client token it uses |
| [settings.md](settings.md) | Every setting of the server, the bridge, and the client: its names, the four places that give its value, the config file, and the command `kessl settings` |
| [development.md](development.md) | The checks, the tests that need a real machine, the merge queue, the changesets, and the releases |
| [nix.md](nix.md) | The flake with its two packages, and the NixOS module |
| [linux-server.md](linux-server.md) | The server and the client on Linux with no Nix: what the machine needs, the packages of each distribution, the release binaries, the commands, and the files |
| [linux-bridge.md](linux-bridge.md) | The bridge on Linux with no Nix: the access that its security key needs, and its commands |
| [linux-services.md](linux-services.md) | The server and the bridge as systemd user services, with the units of `contrib/systemd/` |
| [webassembly.md](webassembly.md) | What compiles for WebAssembly today, and what does not yet |
| [workers.md](workers.md) | How someone deploys the server and its vault to his own Cloudflare account |
| [adr/](adr/) | The decisions, one file each |
| [GLOSSARY.md](../GLOSSARY.md) | The terms |
