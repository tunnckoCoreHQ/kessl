# Client

The binary `kessl` is the command-line client, in `crates/kessl-cli`. It pairs with a server once, and then it asks the server over the [HTTP API](api.md) with its client token, or with the service key of an agent. It opens no entry. It is made for agents first: every command works in a pipe.

The command `kessl bridge` runs the bridge, which is a client of its own, with its own settings and its own pairing. The cargo feature `bridge` gives it on Linux, and the feature is off by default. The command `kessl server` runs the server of a vault on this machine, with the cargo feature `server`, which is off by default too. A release binary has both. The section [The bridge on a machine](../lat.md/architecture.md#the-bridge-on-a-machine) gives its settings, and [ADR-0021](../lat.md/adr/0021-the-bridge-is-a-command-of-the-binary-kessl.md) says why it is in this binary. The rest of this page is about the other commands.

## Rules of every command

- A command that needs a secret reads it from the standard input, and it fails when the standard input is a terminal or is empty.
- Only `kessl unlock` and `kessl service-key add` may prompt. The command `kessl unlock` asks the server first, and it needs a PIN only when the vault has one. It takes the PIN from the variable `KESSL_PIN`, else from a piped standard input, else from a prompt without echo. The section [Service keys](#service-keys) says when `kessl service-key add` asks.
- A command waits two minutes for the answer of the server. A locked server with a prompt asks its owner for the PIN before it answers, so a command for an entry needs no `kessl unlock` first there. The page [api.md](api.md) says when the server answers `423`.
- A value goes out on the standard output alone, with one line end after it. An error goes to the standard error, and the standard output stays empty.
- `--json` gives the answer as JSON on the standard output, and an error as the JSON `{"error", "message"}` on the standard error.
- Each kind of failure has its own exit code.
- With a service key in the variable `KESSL_SERVICE_KEY`, no command prompts, and the commands for entries work while the server is locked. The section [Service keys](#service-keys) gives them.

## Exit codes

The constants are in `crates/kessl-cli/src/failure.rs`.

| Exit code | Code in `--json` | When |
|-----------|------------------|------|
| `0` | | The command did its work |
| `1` | The code of the server, such as `wrong_kind`, `invalid_secret`, or `wrong_pin` | Every other failure |
| `2` | `usage` | The arguments or the standard input are not what the command takes |
| `3` | `not_found` | The vault holds no such entry, or the server has no such client |
| `4` | `more_than_one` | More than one entry of the site, or more than one client, has the name. The error lists their ids, and `--json` has them in `ids`. |
| `5` | `locked`, or `not_confirmed` | No PIN came: the server is locked and no prompt of the server unlocked it, or the owner confirmed no new service key |
| `6` | `unauthorized`, or `no_token` | The server refuses the client token or the service key for this request, or a client that reaches the server over the network is not paired |
| `7` | `not_reachable` | No server answers at the address, or the client has no runtime folder for the socket and no URL |

## The name of an entry

An entry is named `<site>/<name>`, split at the first `/`. The function `find_entry` in `crates/kessl-cli/src/main.rs` lists the entries of the site and takes the one whose id is `<name>`, and then the one whose name is `<name>`. When several entries of the site have the name, the command fails with the exit code `4` and lists their ids. Then `<site>/<id>` picks one.

## Commands

| Command | Standard input | Standard output | With `--json` |
|---------|----------------|-----------------|---------------|
| `kessl status` | | `locked` or `unlocked`. A tab and the time until the idle lock follow for a server that has one. | `{"locked": false}`, with `locks_at` for a server with an idle lock |
| `kessl lock` | | | `{"locked": true}` |
| `kessl unlock` | The PIN, when the vault has one and `KESSL_PIN` is not set | | `{"locked": false}` |
| `kessl ls [site]` | | One line for each entry: `<site>/<name>`, the kind, and the id, with a tab between | The list of the entries without their secrets |
| `kessl show <entry>` | | The secret value | The entry with its secret |
| `kessl add <entry>` | The secret | The id of the new entry | The new entry without its secret |
| `kessl set <entry>` | The secret | | The entry without its secret |
| `kessl rm <entry>` | | | The removed entry without its secret |
| `kessl code <entry>` | | The next code of a `totp` or `hotp` entry | `{"code": "123456"}` |
| `kessl derive <entry> <context> [--length 32]` | | The derived key of a `seed` entry, as hex | `{"key": "<hex>"}` |
| `kessl gen` | | A new random secret | `{"value": "<text>"}` |
| `kessl service-key add <name> [--access read]` | The PIN, only when the server has no prompt | The new service key, which the server shows once | `{"id", "name", "access", "created", "key"}` |
| `kessl service-key ls` | | One line for each service key: the name, the access, and the id, with a tab between | The list of the service keys without the keys |
| `kessl service-key rm <name>` | | | The removed service key without the key |
| `kessl vault` | | The vault name and where it comes from, with a tab between | `{"vault", "source", "file"}` |
| `kessl settings` | | One line for each setting of each of the three programs: the program, the name, the value, and the place that gave the value, with a tab between | A list of `{"program", "name", "value", "source", "file", "reason", "variable"}` |
| `kessl pair <url>` | | | `{"id", "name", "access", "server", "file"}`, without the client token |
| `kessl clients` | | One line for each client: its id, its name, its access, and `paired` or `waiting`, with a tab between | The list of the clients |
| `kessl clients add <name> --access <full\|sign> [--address <url>]` | | The pairing URL of the new client | The new client with its `code` and its `url` |
| `kessl clients rm <client>` | | | The removed client |

### The status of the server

The first field of `kessl status` is `locked` or `unlocked`. For an unlocked server with an idle lock, a tab and the time until that lock follow, such as `locks in 9m 58s`. The function `time_until` in `crates/kessl-cli/src/main.rs` computes that time from the field `locks_at` of the server and from the clock of the client. With `--json`, the answer is the status as the server gives it, and the page [api.md](api.md) owns it. A request for the status is no use of an entry, so it does not move the time of the idle lock.

### The secret value of each kind

`show` prints one field of the secret, and `add` and `set` read the same field from the standard input, so `kessl show a/b | kessl add c/d --kind <kind>` copies a secret. `add` and `set` drop one line end from the end of the standard input.

| Kind | The value | Flags of `add` and `set` |
|------|-----------|--------------------------|
| `password`, the default of `--kind` | The password | `--username` |
| `note` | The text | |
| `api_key` | The key | |
| `totp` | The key in base32 | `--digits` (6), `--period` (30), `--algorithm` (`sha1`) |
| `hotp` | The key in base32 | `--digits` (6), `--counter` (0), `--algorithm` (`sha1`) |
| `seed` | The 32 bytes in base64 | |
| `passkey` | `add` and `set` take the credential in base64. `show` fails with the exit code `1`, because the server gives no credential, and `show --json` gives the entry. | |

A flag that the kind does not take is a usage failure. With `--json`, `add` and `set` read a full secret as JSON, such as `{"kind": "password", "username": "alice", "password": "…"}`, and take no `--kind` and no flag of a kind. `set` keeps the name of the entry.

### The flags of `gen`

`--recipe` names the recipe, and `characters` is the default. The server makes the value, so the page [api.md](api.md) owns what each recipe makes. A flag that the recipe does not take is a usage failure.

| Recipe | Flags |
|--------|-------|
| `characters` | `--length` (20), `--sets` (every set): `lowercase`, `uppercase`, `digits`, `symbols`, with commas between |
| `pronounceable` | `--length` (12) |
| `mask` | `--mask`, which the recipe needs |
| `phrase` | `--words` (6), `--separator` (`-`) |
| `bip39` | `--words` (12) |
| `uuid` | |

`kessl gen | kessl add <entry>` stores a new password, and `add` prints the id. An empty standard input is a usage failure, so a `gen` that fails stores no entry.

## Pairing and the clients

The first command of the client on the machine of its server pairs it over the socket of the vault, with the name `kessl`, the access `full`, and no pairing code, and keeps the pairing. A client on another machine pairs with a pairing URL:

- `kessl pair <url>` sends the pairing code of the URL to its server and keeps the address of the server and the client token under the vault name. It needs no client token. A new pairing of the same vault replaces the one before it. A text that is no pairing URL is a usage failure, and the error quotes no part of it, because the URL holds the pairing code. A code that is wrong, that a client used, or that ended gives the exit code `1` with `wrong_code`.
- `kessl clients` lists the clients of the server. It needs a client with the access `full`.
- `kessl clients add <name> --access <full|sign>` asks the server for a pairing code, and prints the pairing URL of the new client. The address of the URL is `--address`, else the TCP address that this client uses. A client that reaches the server over the socket needs `--address`, because a client of the same machine pairs itself and a client of another machine cannot open the socket. On a standard error that is a terminal, a QR code of the URL comes too, for a phone.
- `kessl clients rm <client>` takes the id or the name of a client, as `find_client` in `crates/kessl-cli/src/main.rs` finds it, and its client token stops working at once.

The page [architecture.md](../lat.md/architecture.md#the-pairing-of-a-client) gives the contract of the pairing.

## Service keys

A service key lets an agent use the vault with no owner there. The agent asks for it, the owner confirms it with the PIN, and the agent holds it. The page [api.md](api.md) owns what each access gives.

These commands need a client of the access `full`:

- `kessl service-key add <name>` makes a service key and prints it: a text that starts with `AGE-SECRET-KEY-PQ-1`. The server shows it this one time. `--access` is `read`, the default, or `write`, which includes `read`. A name that a service key already has fails with the exit code `1` and the code `name_taken`.
- Each new key needs the PIN, while the server is locked and while it is unlocked, and the server stays as it is. A server with a prompt asks its owner there, and the command waits for the answer. A cancel, a prompt that did not show, and the third wrong PIN fail with the exit code `5` and the code `not_confirmed`, and in the next 30 seconds the server shows no prompt. A server with no prompt answers `pin_needed`: then the command takes the PIN from a piped standard input, else from a prompt without echo, and sends the request again. It reads no `KESSL_PIN`, because the owner types the PIN for each key. A wrong PIN fails with the exit code `1` and `wrong_pin`. A vault with no PIN needs none, on an unlocked server. See [ADR-0024](../lat.md/adr/0024-every-new-service-key-needs-the-pin-of-the-owner.md).
- `kessl service-key ls` lists the service keys, the oldest first. It and `rm` need an unlocked server, as a command for an entry does.
- `kessl service-key rm <name>` removes the service key with this id, else the one with this name. A name that no service key has fails with the exit code `3`.

The agent has the service key in the variable `KESSL_SERVICE_KEY`. Then the client sends the service key in place of the client token, and it reads no client token: not from `--client-token-file`, not from `KESSL_TOKEN`, and not from its pairing, and it pairs itself with no server. So an agent needs only the address of the server and the service key.

| Command with a service key | Access |
|----------------------------|--------|
| `status`, `ls`, `show`, `code`, `derive`, `gen` | `read` |
| `add`, `set`, `rm` | `write` |
| `lock`, `unlock`, `service-key` | None. The command fails with the exit code `6`. |

These commands work while the server is locked, and the server stays locked: `kessl status` still prints `locked`. No command with a service key gets the exit code `5`. A command that the access does not give fails with the exit code `6`, and so does every command after the owner removed the service key. `kessl unlock` with a service key fails before it reads or asks for a PIN.

## Which vault, server, and client token

The client takes four settings: `vault`, `dir`, `server`, and `client-token-file`. Each one comes from its flag, then its variable, then the config file `config.toml` in the folder of the vault, then its default. The page [settings.md](settings.md) gives the names, the order, and the defaults of every setting. Every command takes the flags `--vault`, `--dir`, `--server`, `--client-token-file`, and `--json`, before or after its name. A variable that is empty counts as not set.

| What | Order |
|------|-------|
| The vault name | `--vault`, then the variable `KESSL_VAULT`, then the nearest file `.kessl` from the current folder upward, then `default` |
| The address of the server | The URL of `--server`, then the URL in `KESSL_SERVER`, then the URL of the key `server` of the config file, then the address of the pairing, then the socket of the vault: `$XDG_RUNTIME_DIR/kessl/<name>.sock` |
| The client token | The file of `--client-token-file`, then `KESSL_TOKEN`, which holds the token itself, then the file that the setting `client-token-file` names, then the client token of the pairing, which goes only to the server of that pairing. With none and the socket as the address, the client pairs itself over the socket with the access `full`. With none and another address, the command fails with the exit code `6`. The function `client_token` in `crates/kessl-cli/src/settings.rs` reads it. |
| The service key | The variable `KESSL_SERVICE_KEY`, which holds the key itself. It is a secret and so no setting, and it wins over every source of the client token. The function `service_key` in `crates/kessl-cli/src/settings.rs` reads it. |

The file `.kessl` holds the vault name on its first line. The folder of the vault is the setting `dir`, and `$XDG_CONFIG_HOME/kessl/<name>` or `$HOME/.config/kessl/<name>` by default: it holds the config file. The client keeps its pairing under the vault name, in `$XDG_CONFIG_HOME/kessl-client/<name>/kessl.json`, or the same under `$HOME/.config`. The command `kessl server run` listens on the socket of the vault, and the first command of the client pairs itself there, so a vault name alone finds the server and the client token. A client on another machine needs no file of a server: `kessl pair <url>` keeps the address of the server and the client token, and every later command takes them from the pairing.

The client and the server are on one machine and run as one user by default, because no other user can open the socket. That is also why a client on the machine pairs itself with no code. A URL in the setting `server` is the TCP address of a server that runs with `--listen`, such as `http://192.0.2.7:7377`, for a server on another machine. TCP has no TLS yet, so the pairing code, the client token, the PIN, and every secret cross the network in plain text. Without `XDG_RUNTIME_DIR` and without a URL, a command fails with the exit code `7`. The module `client` of `kessl-core` owns the address, and the page [architecture.md](../lat.md/architecture.md) gives its contract.

The client uses no HTTP proxy. The function `Server::new` in `crates/kessl-cli/src/server.rs` turns off the proxy of `ureq`. So the client ignores the variables `ALL_PROXY`, `HTTPS_PROXY`, and `HTTP_PROXY`, and their lowercase forms, because an HTTP proxy would get the pairing code, the client token, the PIN, and every secret in plain text.

`kessl vault` prints the vault name and its source: `the flag --vault`, `the variable KESSL_VAULT`, `the file <path>`, or `the default`. It asks no server.

`kessl settings` prints every setting of each of the three programs with its value and its place, and a setting with no value with the reason. It finds the settings of each program apart, the way that program finds them when it starts in the same folder with the same variables. It asks no server. The page [settings.md](settings.md) gives its contract.

## Skill for agents

The file `docs/skills/kessl/SKILL.md` is a skill for an agent that uses the client. The link `skills` at the root of the repo points to `docs/skills`.
