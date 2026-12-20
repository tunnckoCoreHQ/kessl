# Settings

This page gives every setting of the three programs: the server `kessl server`, the bridge `kessl bridge`, and the client `kessl`. It gives the names of each setting, the places that give its value, and the order of those places. The module `settings` of `kessl-core`, in `crates/kessl-core/src/settings.rs`, owns the names and the order, and the three programs take their settings through it. The program names of the server and the bridge are `kessl-server` and `kessl-bridge`, and `kessl settings` prints those names. See [ADR-0021](../lat.md/adr/0021-the-bridge-is-a-command-of-the-binary-kessl.md) and [ADR-0025](../lat.md/adr/0025-the-server-crate-is-a-library-and-kessl-server-runs-it.md).

## The four places

A setting comes from the first of these places that gives a value:

1. Its flag, `--<name>`.
2. Its variable, `KESSL_<NAME>`: the name in uppercase, with a `_` for each `-`. A variable that is empty counts as not set.
3. The config file, with the name as the key.
4. Its default.

The function `Setting::first_given` in `crates/kessl-core/src/settings/setting.rs` holds the order of the first three places. The host gives the default.

## The settings

| Name and key | Flag | Variable | Programs | Default |
|--------------|------|----------|----------|---------|
| `vault` | `--vault` | `KESSL_VAULT` | All three | `default`. Before that, the client alone takes the first line of the nearest file `.kessl` from the current folder upward. |
| `dir` | `--dir` | `KESSL_DIR` | All three | `$XDG_CONFIG_HOME/kessl/<vault>`, or `$HOME/.config/kessl/<vault>` |
| `store` | `--store` | `KESSL_STORE` | `kessl server` | `file://$XDG_DATA_HOME/kessl/<vault>`, or `file://$HOME/.local/share/kessl/<vault>` |
| `listen` | `--listen` | `KESSL_LISTEN` | `kessl server` | None: the server listens only on the socket of the vault. A value adds a TCP address, which has no TLS yet. |
| `lock-after` | `--lock-after` | `KESSL_LOCK_AFTER` | `kessl server`, and only its command `run` has the flag | `10m` |
| `pinentry` | `--pinentry` | `KESSL_PINENTRY` | `kessl server`, and only its command `run` has the flag | `pinentry`: a path, or a name in a folder of `PATH` |
| `server` | `--server` | `KESSL_SERVER` | `kessl bridge`, `kessl` | The address of the pairing of the client, else the socket of the vault, `$XDG_RUNTIME_DIR/kessl/<vault>.sock`. A value is a TCP address as a URL, which has no TLS yet. |
| `client-token-file` | `--client-token-file` | `KESSL_CLIENT_TOKEN_FILE` | `kessl` | None: the pairing of the client gives the client token |
| `bridge-token-file` | `--bridge-token-file` | `KESSL_BRIDGE_TOKEN_FILE` | `kessl bridge` | None: the pairing of the bridge gives its client token |

The enum `Setting` in `crates/kessl-core/src/settings/setting.rs` is this table: the name, the programs, and whether the config file can give the setting. A new setting adds a variant there, its default in `Machine::get` in `crates/kessl-core/src/settings/machine.rs`, and its flag in each program that takes it. A test of each program checks that its flags are the settings of that program.

- The value of a setting is text. Each program reads the text as what it needs with `Value::parse`, and an error names the place that gave the text.
- `vault` and `dir` find the config file, so the config file cannot give them.
- The value of `server` loses a `/` at its end, because the bridge and the client add a path to it.
- The function `Machine::socket` gives the socket of the vault, for the server and for the default of `server`. Without `XDG_RUNTIME_DIR`, or with an empty one, it gives `Error::NoRuntimeDir`, and `server` has no default. With no value, `listen` gives `Error::OnlySocket`, which the server reads as "the socket alone". See [ADR-0014](../lat.md/adr/0014-a-server-listens-on-a-unix-socket-and-on-tcp-only-when-asked.md).
- A variable of kessl or of a home folder that is no UTF-8 text stops the program.
- A flag that says what one command does is no setting: `--json`, and the flags of `add`, `set`, `gen`, and `derive`.

## The config file

The config file is `config.toml` in the folder of the vault, which the setting `dir` names. It is TOML, and its keys are the names of the settings. Each program reads the file of its own folder and takes only its own settings from it. On one machine, the three programs have the same default folder, so they read the same file. A client on a machine with no server reads the file of its own folder, which holds no file of a server.

```toml
store = "s3://bucket/folder"
listen = "127.0.0.1:7400"
lock-after = "30m"
server = "http://127.0.0.1:7400"
```

- A folder with no config file is not an error.
- A value is a text, a number, `true`, or `false`.
- The function `ConfigFile::parse` in `crates/kessl-core/src/settings/file.rs` refuses a key that is no setting, the keys `vault` and `dir`, and a value that is a table, a list, or a date. The program then stops with an error that names the file, so a typing mistake does not pass in silence.

## Secrets

A secret is never a setting, so no key of the config file holds one. Each secret stays in its variable, in its own file, or in the pairing of its client.

| Secret | Variable | File |
|--------|----------|------|
| The PIN | `KESSL_PIN` | None |
| The client token of `kessl` | `KESSL_TOKEN` | The file that `client-token-file` names, else the pairing |
| The client token of the bridge | None | The file that `bridge-token-file` names, else the pairing |
| A service key | `KESSL_SERVICE_KEY` | None. The agent keeps it where it chooses. |

The client takes the client token from the file of the flag `--client-token-file`, then from `KESSL_TOKEN`, then from the file that the setting `client-token-file` names, then from its pairing. A service key in `KESSL_SERVICE_KEY` wins over all of them. The pairing of a client is in `$XDG_CONFIG_HOME/kessl-client/<vault>/`, apart from the folder of the vault, and the page [architecture.md](../lat.md/architecture.md#the-pairing-of-a-client) gives it. With no flag, no variable, and no config file for `server`, the address of the pairing wins over the socket, and `kessl settings` names the pairing as the place: `the pairing <file>`.

## The command `kessl settings`

The command `kessl settings` prints every setting of each of the three programs: the program, the name, the value, and the place that gave the value, with a tab between. It asks no server.

```text
$ kessl settings
kessl-server  vault              default                            the default
kessl-server  dir                /home/a/.config/kessl/default      the default
kessl-server  store              s3://bucket/folder                 the file /home/a/.config/kessl/default/config.toml
kessl-server  listen             127.0.0.1:7400                     the variable KESSL_LISTEN
kessl-server  lock-after         30m                                the file /home/a/.config/kessl/default/config.toml
kessl-bridge  vault              default                            the default
...
kessl         server             http://127.0.0.1:7400              the flag --server
```

- The command finds the settings of each program apart, the way that program finds them when it starts in the same folder with the same variables. So only the lines of `kessl` take the vault name from a file `.kessl`.
- The flags `--vault`, `--dir`, `--server`, and `--client-token-file` of the command count for each program that takes the setting.
- A flag or a variable that only another process got does not show, and the settings of a server on another machine are on that machine.
- A setting with no value has an empty value and the place `no value: <reason>`.
- With `--json`, the answer is a list of `{"program", "name", "value", "source", "file", "reason", "variable"}`. The `source` is `flag`, `variable`, `file`, `default`, or `none`.

## Another host

`Setting`, `Setting::first_given`, `ConfigFile`, and `Value` read no file and no variable of a process, and they compile for `wasm32-unknown-unknown`. A host with no flags and no config file gives `None` for both, and its own lookup of a variable. So a server on Cloudflare Workers takes `KESSL_STORE` from the variables of the Worker with `Setting::Store.first_given(None, lookup, None)`.

`Machine` and `Environment` in `crates/kessl-core/src/settings/machine.rs` are the host of the three programs on a Linux machine: the variables of the process, the XDG folders, the config file, and the defaults. That module builds only for Unix.
