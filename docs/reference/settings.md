---
description: Every setting of the server, the bridge, and the CLI, the four places that give its value, and the config file.
---

# Settings

A setting tells the server, the bridge, or the CLI where a thing is or how to run. Each setting comes from the first of four places that gives a value:

1. Its flag, `--<name>`.
2. Its variable, `KESSL_<NAME>`, which is the name in uppercase with a `_` for each `-`. An empty variable counts as not set.
3. The config file, with the name as the key.
4. Its default.

## The settings

| Name | Used by | Default |
| --- | --- | --- |
| `vault` | All three | `default`. Before that, the CLI takes the first line of the nearest file `.kessl` from the current folder upward. |
| `dir` | All three | `$XDG_CONFIG_HOME/kessl/<vault>`, or `$HOME/.config/kessl/<vault>` |
| `store` | The server | `file://$XDG_DATA_HOME/kessl/<vault>`, or `file://$HOME/.local/share/kessl/<vault>` |
| `listen` | The server | None: the server listens only on the socket of the vault. A value adds a TCP address, which has no TLS yet. |
| `lock-after` | The server, for `kessl server run` | `10m`. The value `never` turns the idle lock off. |
| `pinentry` | The server, for `kessl server run` | `pinentry`: a path, or a name in a folder of `PATH` |
| `server` | The bridge and the CLI | The address of the pairing, else the socket of the vault, `$XDG_RUNTIME_DIR/kessl/<vault>.sock`. A value is a TCP address as a URL, such as `http://192.0.2.7:7377`. |
| `client-token-file` | The CLI | None: the pairing gives the client token |
| `bridge-token-file` | The bridge | None: the pairing gives the client token of the bridge |

- The URL of a storage is `file:///folder` for a local folder, or `s3://bucket/folder` for a storage with the S3 API, which takes its settings from the `AWS_*` variables.
- A flag that changes what one command does is no setting, such as `--json` and the flags of `add`, `set`, `gen`, and `derive`.

## The config file

The config file is `config.toml` in the folder that `dir` names. Its keys are the names of the settings. The server, the bridge, and the CLI read the file of their own folder, and each one takes only its own settings from it. On one machine, the three have the same default folder, so they read the same file.

```toml
store = "s3://bucket/folder"
listen = "127.0.0.1:7400"
lock-after = "30m"
server = "http://127.0.0.1:7400"
```

- A folder with no config file is not an error.
- A value is a text, a number, `true`, or `false`.
- The file cannot give `vault` and `dir`, because they find the file.
- A key that is no setting, a table, a list, or a date stops the program with an error that names the file. So a typing mistake does not pass in silence.

## Secrets

A secret is never a setting, so no key of the config file holds one. Each secret stays in its variable, in its own file, or in the pairing of its client.

| Secret | Where it comes from |
| --- | --- |
| The PIN | The prompt, or the variable `KESSL_PIN`. A new PIN comes from `KESSL_NEW_PIN`. |
| The client token of the CLI | The file of `--client-token-file`, then the variable `KESSL_TOKEN`, then the file that the setting `client-token-file` names, then the pairing |
| The client token of the bridge | The file that `bridge-token-file` names, else the pairing |
| A service key | The variable `KESSL_SERVICE_KEY`. It wins over every client token. |

The pairing of each client is in `$XDG_CONFIG_HOME/kessl-client/<vault>/`, apart from the folder of the vault, so a client needs no server on its machine.

## The command `kessl settings`

The command prints every setting of the server, the bridge, and the CLI, with its value and the place that gave it. It asks no server. It finds the settings of each one the way that part finds them when it starts in the same folder with the same variables.

```text
$ kessl settings
kessl-server  store       s3://bucket/folder     the file /home/alice/.config/kessl/default/config.toml
kessl-server  listen      127.0.0.1:7400         the variable KESSL_LISTEN
kessl-server  lock-after  30m                    the file /home/alice/.config/kessl/default/config.toml
kessl         server      http://127.0.0.1:7400  the flag --server
```

A setting with no value has an empty value and the place `no value: <reason>`. With `--json`, the answer is a list of `{"program", "name", "value", "source", "file", "reason", "variable"}`, and the `source` is `flag`, `variable`, `file`, `default`, or `none`.
