# The bridge is a command of the binary kessl

The binary `kessl` runs the bridge as `kessl bridge`, behind the cargo feature `bridge`, so a release has one binary fewer. Superseded by [[0026-only-the-code-on-soft-fido2-is-under-the-agpl|ADR-0026]].

The bridge was the binary `kessl-bridge`, in a crate of its own. A release had three binaries, the flake had three packages, and a user put three binaries on the path and kept them at one version. The bridge and the client `kessl` share most of their code: the settings, the address of the server, and the pairing.

Now the binary `kessl` runs the bridge as `kessl bridge`, and `kessl bridge pair <url>` pairs it. The loop of the bridge is the module `bridge` of the library of `kessl-cli`, so the tests of the bridge and the test of the whole chain in `kessl-server` run it on a device in memory. The bridge is still a client of its own: it keeps its settings, its access `sign`, and its pairing, apart from the client `kessl`. It also keeps the name `kessl-bridge` among the pairings and in `kessl settings`, so a bridge that paired before keeps its pairing. The systemd user service of the NixOS module keeps the name `kessl-bridge`.

The cargo feature `bridge` of `kessl-cli` gives the bridge. It is on by default, and it has an effect only on Linux, the one system with `/dev/uhid`. A build with `--no-default-features` gives a client with no `soft-fido2-transport` and no command `kessl bridge`, for a machine that never shows a security key.

The flags of `kessl bridge` take the place of the global flags of `kessl` with the same names. So `kessl bridge --help` shows the settings of the bridge and no setting of the client, and the bridge refuses the flags `--json` and `--client-token-file` of the client.

We rejected a binary of its own for the bridge, because it gives a user one more binary to install and to keep at the version of the client, for code that the two share.

Superseded by [[0026-only-the-code-on-soft-fido2-is-under-the-agpl|ADR-0026]]: the feature `bridge` is off by default, because it links `soft-fido2`, and the loop of the bridge is the module `bridge` of the crate `kessl-fido`.
