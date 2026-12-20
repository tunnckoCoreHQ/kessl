# The server crate is a library, and kessl server runs it

The crate `kessl-server` holds the server and no command line. The CLI runs it on a Linux machine as `kessl server`, behind the cargo feature `server`, which is off by default.

The crate `kessl-server` held two startups: the Linux binary `kessl-server` with a command line of its own, and the Worker of [[0022-the-worker-is-the-server-crate-built-for-webassembly|ADR-0022]]. So the server crate held a second CLI, and a release had two binaries that a user put on the path and kept at one version.

Now the crate is a library. It holds the router, the state of the server, and the pieces of each host. On Linux, its module `machine` holds the key protection `systemd-creds`, the system clock, the pinentry prompt, the socket of the vault, and the listeners. On `wasm32-unknown-unknown`, its module `cloudflare` holds the Worker, as before. The commands `init`, `run`, `join`, `add-server`, `recover`, `rotate`, `pin`, `copy`, and `clients` are the subcommands of `kessl server`, in the module `server_command` of `kessl-cli`: the flags, the settings, the questions in the terminal, and the files of the folder of the vault.

The cargo feature `server` of `kessl-cli` gives the command `kessl server`. It is off by default, so a plain build of the CLI is a client and compiles no server. The release binary and the Nix package turn it on. The flags of `kessl server` take the place of the global flags of `kessl` with the same names, as the flags of `kessl bridge` do in [[0021-the-bridge-is-a-command-of-the-binary-kessl|ADR-0021]], and the server refuses `--json`, `--server`, and `--client-token-file`. The server keeps the name `kessl-server` in `kessl settings`, the systemd user service keeps the name `kessl-server`, and the server key keeps the credential name `kessl-server-key`. So a vault from before opens as it did, and only the command that starts the server changes.

We rejected a binary `kessl-server` beside the CLI, because the two share the settings and the client, and one binary is one thing to install and to keep at one version. We rejected the commands of the server in the library of `kessl-server`, because the Worker and every other user of the library would then build `clap`, the questions in the terminal, and the QR codes.

## Consequences

The server starts with `kessl server run`, and a release has one binary.

- The tests of the commands moved with them to `kessl-cli`, and they run `kessl server`. Each test file that runs it names the feature `server` in `required-features`, so a plain `cargo test` skips it, and CI also runs `cargo test --all-features`.
- The flake has one package, `kessl`. The NixOS module and the unit in `contrib/systemd/` run `kessl server run`.
- The library prints the lines of the listeners and of the prompt with the prefix `kessl server:`, as the commands do.
