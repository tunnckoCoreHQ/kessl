# kessl [![license](https://badgen.net/github/license/tunnckoCoreHQ/kessl)](LICENSE)

[![depot ci](https://badgen.net/github/checks/tunnckoCoreHQ/kessl/master?label=depot%20ci&icon=https://depot.dev/favicon-dark/favicon.svg)](https://github.com/tunnckoCoreHQ/kessl/commits/master)
[![nightly publish](https://badgen.net/github/checks/tunnckoCoreHQ/kessl/master/Release%20%2F%20nightly?label=nightly%20publish)](https://github.com/tunnckoCoreHQ/kessl/releases/tag/nightly)
[![stable publish](https://badgen.net/github/checks/tunnckoCoreHQ/kessl/master/Release%20%2F%20release?label=stable%20publish)](https://github.com/tunnckoCoreHQ/kessl/releases/latest)
[![stable](https://badgen.net/https/github.com/tunnckoCoreHQ/kessl/releases/latest/download/badge.json)](https://github.com/tunnckoCoreHQ/kessl/releases/latest)
[![nightly](https://badgen.net/https/github.com/tunnckoCoreHQ/kessl/releases/download/nightly/badge.json)](https://github.com/tunnckoCoreHQ/kessl/releases/tag/nightly)

A post-quantum vault for passkeys and secrets, in the line of [pass](https://www.passwordstore.org) and [passless](https://github.com/pando85/passless). Each entry is one [age](https://age-encryption.org) file with post-quantum encryption, and the vault is a tree of plain folders and files, on a disk or in a storage with the S3 API. You host it yourself, and kessl shows your computer a security key, so a browser can use the passkeys in the vault.

**Thank you, [Depot CI](https://depot.dev/products/ci), for powering our builds and releases.**

kessl has two parts. A server holds your encrypted entries and answers requests over HTTP. A bridge shows your computer a security key and passes each request of a browser to the server. An entry is a note, an API key, a password, a TOTP or HOTP key, a passkey, or a seed for derived keys.

The section [Install](#install) gives the binaries of a release. The section [Status and limits](#status-and-limits) says what the tests prove and what they do not.

## Highlights

- **A security key with no hardware.** The bridge makes a device with the name `kessl` on `/dev/uhid`, and the computer sees it as a security key. kessl has no browser extension.
- **Passkeys that stay in the server.** The server signs each login. The bridge holds no key, and it pairs with the access `sign`, which gives the secret of no entry. The HTTP API returns a passkey entry without its credential.
- **Post-quantum encryption.** Each entry is one `age` file, sealed to post-quantum recipients.
- **Post-quantum passkeys.** The security key offers ML-DSA-65, ML-DSA-44, EdDSA, and ES256, in this order. The website picks by its own order.
- **A recovery key that needs no kessl.** It has a slot in every entry, so it opens each file with `age` alone.
- **A storage that shows no site name.** The folder of a site has a keyed hash as its name. The storage is a local folder, or a storage with the S3 API.
- **A server key that needs the machine and a PIN.** A PIN encrypts it, and the command `systemd-creds --user` seals the result to the TPM. The server holds it in memory only while it is unlocked.
- **A server that starts locked.** The first start makes the vault and asks for a new PIN. Every later start is locked until you give the PIN.
- **No prompt on a login with an unlocked server.** An unlocked server signs each login at once and reports the user as present and verified. Unlocking the server with the PIN is the one act of consent.
- **A server that locks itself.** After 10 minutes with no use of an entry, the server drops the server key from memory and waits for the PIN again. The flag `--lock-after` sets another idle time, or `never`.
- **A stable PRF output.** A passkey gives a PRF output for an input of a website. The same passkey and the same input give the same value, also after a restart of the server.
- **Seven kinds of entries, stored the same way.** The server returns a note, an API key, or a password, computes a TOTP or HOTP code, signs with a passkey, and derives a key from a seed. A generator makes new secrets from six recipes.
- **Clients that pair once.** Each client pairs with the server and gets a client token of its own. On the machine of the server it pairs itself, and from another machine or a phone it pairs with a pairing URL or its QR code. You list the clients and remove one, and its client token stops working at once.
- **Service keys for agents.** An agent asks for a service key, with the access `read` or `write`, and you confirm it with the PIN. The agent then uses the vault with no owner there, also while the server is locked.

## How it works

The server holds the vault and the server key. It starts locked, and the PIN unlocks it. While it is unlocked, it opens entries with the server key and answers without asking the owner. While it is locked, a request for an entry makes it ask you for the PIN in a window of a pinentry program, and then it goes on with the same request. With no pinentry program, it refuses the request. A request with a service key gets its answer while the server is locked, and it shows no prompt. After its idle time with no use of an entry, it locks itself.

A client opens no entry. Every client pairs with the server once and gets a client token of its own, and then it sends each request with that client token. The server returns a value, a code, a derived key, or a signature. The access of a client says what its client token is good for: `full` for every request, and `sign` only for the requests of a security key and for the state of the server. The bridge pairs with the access `sign`.

A passkey login goes this way:

1. A website asks the browser for a passkey.
2. The browser sends a CTAP request to the security key `kessl`.
3. The bridge reads the request from `/dev/uhid` and sends it to the server as `POST /v1/ctap`, with its client token.
4. The server loads the passkeys of the site from the vault, signs, and returns the CTAP response.
5. The bridge writes the response to `/dev/uhid`, and the browser gives the result to the website.

Creating a passkey goes the same way. The server stores the new passkey as an entry before it answers. While the server works on a request, the bridge keeps the browser waiting with keepalive packets. When the server does not answer in two minutes, the bridge gives the browser a CTAP error.

The page [lat.md/architecture.md](lat.md/architecture.md) gives the storage layout, the contract of the bridge, and what a browser sees. The folder [lat.md/adr](lat.md/adr/adr.md) holds the decisions.

## Entries

An entry has a site, a name, and a secret. The kind of an entry says what the secret is and what the server does with it. Every kind is stored and encrypted the same way.

| Kind | Secret | What the server does on request |
| --- | --- | --- |
| `note` | A text | Returns the text |
| `api_key` | A key | Returns the key |
| `password` | A password, with or without a username | Returns them |
| `totp` | A base32 key, the digits, the period, and the algorithm | Returns the current code |
| `hotp` | A base32 key, the digits, the counter, and the algorithm | Returns the code of the counter, then stores the counter plus one |
| `passkey` | A WebAuthn credential | Signs a login and gives a PRF output. It never returns the private key. |
| `seed` | Random bytes | Returns a derived key for a context |

A code has from 6 to 8 digits, with SHA-1, SHA-256, or SHA-512. A derived key comes from HKDF with SHA-256, with the context as the info, and it has 8160 bytes at most.

The generator makes a new secret from a recipe and stores nothing. The recipes are `characters`, `pronounceable`, `mask`, `phrase`, `bip39`, and `uuid`. The page [docs/api.md](docs/api.md) gives every route, every recipe, and every error code.

## Install

kessl runs on a Linux machine with a TPM and `systemd-creds`. A release has the binary `kessl`, for Linux x86_64 and Linux arm64. It runs the server as `kessl server` and the bridge as `kessl bridge`. These commands put the binary of the latest release in `~/.local/bin`:

```sh
mkdir -p ~/.local/bin
curl -fsSL "https://github.com/tunnckoCoreHQ/kessl/releases/latest/download/kessl-$(uname -m)-unknown-linux-gnu.tar.gz" \
  | tar -xz -C ~/.local/bin kessl
```

The binary needs glibc 2.39 or newer, and the server of a release has the storage with the S3 API. The page of the [releases](https://github.com/tunnckoCoreHQ/kessl/releases) has the notes of each version.

A merge to `master` that changes what users get builds a nightly, a version such as `0.2.0-nightly.20261220.40`. The prerelease [Nightly](https://github.com/tunnckoCoreHQ/kessl/releases/tag/nightly) always holds the last one, and its notes give the commands.

On NixOS, the flake of this repo gives the binary and a module that opens `/dev/uhid` and runs the server and the bridge as user services: see [docs/nix.md](docs/nix.md).

On Linux with no Nix, such as Debian, Ubuntu, Fedora, or Arch: [docs/linux-server.md](docs/linux-server.md) runs the server and the client, [docs/linux-bridge.md](docs/linux-bridge.md) runs the bridge, and [docs/linux-services.md](docs/linux-services.md) runs the two as systemd user services.

To build kessl from this repo, run `cargo build --release`. The file `rust-toolchain.toml` picks the stable toolchain. The binary is `target/release/kessl`. Every cargo feature is off by default, so this build is the client alone. The feature `server` of `kessl-cli` adds the command `kessl server`, its feature `passkey` adds the passkey logic to that server, and on Linux its feature `bridge` adds the command `kessl bridge`. A release has all three, and the storage with the S3 API: `cargo build --release -p kessl-cli --features server,passkey,bridge,kessl-server/s3`.

## Run it

### The first start

```sh
kessl server run
```

The first start makes the vault. The command asks for a new PIN twice, prints the recovery key, and then listens on the socket of the vault, unlocked. Only its user can open that socket, and the bridge and the client connect to it. It stops on Ctrl-C.

```text
$ kessl server run
New PIN:
New PIN again:
AGE-SECRET-KEY-PQ-1...
This is the recovery key. Keep it offline: kessl does not show it again.
kessl server: listening on /run/user/1000/kessl/default.sock
```

- **The PIN** is any text of 4 characters or more. You give it each time you unlock the server.
- **The recovery key** is the text that starts with `AGE-SECRET-KEY-PQ-1`. Keep it offline, because kessl does not show it again. It goes to the standard output, and every other line goes to the standard error.

The client `kessl` and the bridge pair themselves over that socket on their first request, so they need no step: `kessl` with the access `full`, and the bridge with `sign`. Each one keeps its client token in `~/.config/kessl-client/<vault>/`.

Then start the bridge in a second terminal. It makes the security key `kessl`. It opens `/dev/uhid`, so the user that runs it needs read and write access to `/dev/uhid`.

```sh
kessl bridge
```

### Every later start

A server with a vault starts locked.

```text
$ kessl server run
kessl server: the server starts locked, and it asks for the PIN when a request needs an entry
kessl server: listening on /run/user/1000/kessl/default.sock
```

When a login in a browser or a command of the client needs an entry, the server shows a prompt for the PIN. It runs the program `pinentry` of the machine, or the program of the setting `pinentry`. With the right PIN it unlocks and answers the request. You have three tries. After a cancel, the server answers `locked` for 30 seconds and shows no prompt in that time.

On a machine with no pinentry program, the server says so at its start, and a locked server refuses every request for an entry. The client also asks for the PIN and unlocks the server.

```text
$ kessl unlock
PIN:
```

The command `kessl lock` locks the server again.

An unlocked server also locks itself after 10 minutes with no use of an entry, and `kessl unlock` unlocks it again. The command `kessl status` shows the time that is left. The flag `--lock-after` sets another idle time, such as `30m` or `8h`, and `--lock-after never` turns the idle lock off.

### A server with no terminal

A service has no terminal to ask for a PIN, so make the vault by hand first.

```sh
kessl server init
```

The command `kessl server init` does what the first start does, and it does not listen: it asks for a new PIN twice and prints the recovery key. It stops with an error when the folder already holds `server.key`. After it, the service runs `kessl server run`, which starts locked, and `kessl unlock` unlocks it.

When `kessl server run` finds no vault and no way to get a PIN, it stops with one line that says to run `kessl server init`.

### A start with no person there

The variable `KESSL_PIN` gives the PIN to a machine that must start with no person there. With it, `kessl server run` unlocks at its start.

A new vault takes its PIN from the variable too, with no prompt. Then `kessl server run` prints the recovery key to its standard output, and for a service that is the log.

### The settings

Every setting comes from one of four places, in this order: its flag, its variable `KESSL_<NAME>`, the file `config.toml` in the folder of the vault, and its default. The key in the file is the name of the flag, such as `listen = "127.0.0.1:7400"`. The command `kessl settings` prints every setting of each program with its value and the place it came from. A secret is never a setting: the PIN and the client tokens stay in their variables, their own files, and the pairings of the clients. The page [docs/settings.md](docs/settings.md) gives the contract.

| Flag | Variable | Command | What it sets | Default |
| --- | --- | --- | --- | --- |
| `--vault` | `KESSL_VAULT` | all three | The name of the vault, which picks the default folders and the socket | `default` |
| `--dir` | `KESSL_DIR` | all three | The folder of the vault: `config.toml` and the own files of the program | `$XDG_CONFIG_HOME/kessl/<name>` |
| `--store` | `KESSL_STORE` | `kessl server` | The storage of the vault, as a URL | `file://$XDG_DATA_HOME/kessl/<name>` |
| `--listen` | `KESSL_LISTEN` | `kessl server` | A TCP address to listen on too, for a client on another machine. TCP has no TLS yet. | None: only the socket `$XDG_RUNTIME_DIR/kessl/<name>.sock` |
| `--lock-after` | `KESSL_LOCK_AFTER` | `kessl server run` | The idle time: the server locks itself after this long with no use of an entry, such as `30m` or `8h`. The value `never` turns the idle lock off. | `10m` |
| `--pinentry` | `KESSL_PINENTRY` | `kessl server run` | The pinentry program that asks for the PIN of a locked server and of each new service key | `pinentry` |
| `--server` | `KESSL_SERVER` | `kessl bridge`, `kessl` | The TCP address of the server, as a URL. TCP has no TLS yet. | The address of the pairing, else the socket of the vault |
| `--client-token-file` | `KESSL_CLIENT_TOKEN_FILE` | `kessl` | A file that holds the client token, in place of the pairing | None: the pairing |
| `--bridge-token-file` | `KESSL_BRIDGE_TOKEN_FILE` | `kessl bridge` | A file that holds the client token of the bridge, in place of the pairing | None: the pairing |

An XDG variable that is not set gives the folder under `$HOME`: `$HOME/.config/kessl/<name>` and `$HOME/.local/share/kessl/<name>`. The URL of a storage is `file:///folder` for a local folder, or `s3://bucket/folder` for a storage with the S3 API, which takes its settings from the `AWS_*` variables of the environment. The config file cannot give `vault` and `dir`, because they find the file.

### More than one vault

Every vault has a name, and one server serves one vault. A second vault needs its own name:

```sh
kessl server run --vault work
kessl bridge --vault work
```

Each server listens on the socket of its vault, `$XDG_RUNTIME_DIR/kessl/<name>.sock`, so the bridge and the client need only the name of the vault. A second server of the same name stops with an error. Each vault has its own folders, server key, recovery key, PIN, and clients. The bridge of the vault `default` makes the security key `kessl`, and the bridge of every other vault makes `kessl (<name>)`, so a browser shows which one it asks.

### A second server

Two servers can hold one vault, each with its own server key. The new server makes its key, and a server that holds the vault gives that key a slot in every file:

```sh
# On the new server. It prints the recipient of its server key.
kessl server join > second.recipient

# On a server that holds the vault. It writes every file again.
kessl server add-server "$(cat second.recipient)"

# On the new server, with the storage that both servers use.
kessl server run --store s3://bucket/kessl
```

The command `join` asks for a PIN as `init` does, and it makes no vault. The two servers keep the paired clients in the storage that they share, so a client that paired with one of them is a client of the other. The command `add-server` opens the server key of its own server, so it asks for the PIN of that server. The server of the vault can run during the command, and it needs no restart. Whoever changes the recipient on its way gets a slot in every file, so carry it over a channel that you trust. See [ADR-0010](lat.md/adr/0010-each-server-has-its-own-server-key.md).

Each server can also keep the vault in a storage of its own, such as a folder on your machine and a bucket with the S3 API. The command `copy` makes the two storages hold the same files, both ways:

```sh
# On the server of this machine, with the S3 API of the other storage in the AWS_* variables.
kessl server copy s3://kessl-vault
```

A storage with no vault gets the vault, with the recipients of this one. The two storages must list the same recipients: run `add-server` for each storage, or run `join` and `add-server` before the first copy. Of two files of one entry, the one with the later time inside wins, and a delete mark wins over an older entry. The copy moves passkeys too. It runs once: run it again, such as from a timer, to keep the two storages the same. See [ADR-0016](lat.md/adr/0016-the-later-file-of-an-entry-wins-a-copy.md).

### A new server key

A server gets a new server key in the slot of its old one, in every file of the vault. The old server key then opens nothing, and the slots of the recovery key and of the other servers stay. Stop the server of this vault first, and start it again after.

```sh
# The machine or its TPM is gone, or you have no PIN: the recovery key opens the vault.
kessl server recover

# The server key may have leaked, or it is time for a new one: the PIN opens it.
kessl server rotate
```

- **`recover`** asks for the recovery key and for a new PIN twice. Use it on a new machine with the vault and no server key, or on a machine whose server key no longer opens.
- **`rotate`** asks for the PIN and for a new PIN twice. Use it on a machine whose server key still opens.
- **Both** print the recipient of the new server key first, write every file of the vault again, and put a new `server.key` in the folder. The paired clients stay, because the storage keeps them, so a client goes on with no new pairing. Remove a client whose client token leaked with `kessl clients rm`.
- **More than one server.** The recovery key does not know whose slot to replace, so `recover` asks for the recipient of the server key to replace: `kessl server recover --replace <recipient>`. The command `join`, `recover`, or `rotate` printed it when it made that key.
- **A run that stops halfway** leaves every file open to the recovery key and to the other servers. Run `kessl server recover --replace` with the recipient that the run printed, and it finishes the work. A vault with one server needs no `--replace`.
- **Service keys.** The file of a service key holds the server key of the server that made it, so the service keys of this server stop working. Make them again after the command.

With no terminal, the recovery key comes from the standard input, the PIN from the variable `KESSL_PIN`, and the new PIN from the variable `KESSL_NEW_PIN`. See [ADR-0015](lat.md/adr/0015-a-server-gets-a-new-server-key-in-the-slot-of-the-old-one.md).

### A new PIN

The command `kessl server pin` asks for the PIN and for a new PIN twice, and it seals the server key again with the new PIN. The server key stays the same, so no file of the vault changes. The command cannot remove the PIN. A server that runs takes the old PIN until it starts again. With no terminal, the PIN comes from the variable `KESSL_PIN`, and the new PIN from the variable `KESSL_NEW_PIN`.

### The client

The binary `kessl` is a client like `pass`, made for agents first. A secret comes in on the standard input, and a value goes out on the standard output alone, so every command works in a pipe. Only `kessl unlock` and `kessl service-key add` may prompt. The command `kessl unlock` takes the PIN from the variable `KESSL_PIN`, else from a piped standard input, else from a prompt without echo. Every command but `kessl bridge` takes `--json`.

```sh
kessl status                                    # unlocked  locks in 9m 58s
kessl gen --length 32 | kessl add example.com/alice --username alice
kessl show example.com/alice                    # the password
kessl ls example.com                            # example.com/alice  password  <id>
echo "a note" | kessl add example.com/todo --kind note
echo "JBSWY3DPEHPK3PXP" | kessl add example.com/otp --kind totp
kessl code example.com/otp                      # 123456
kessl derive example.com/seed ssh --length 32   # a derived key of a seed, as hex
kessl gen --recipe phrase --words 6
kessl set example.com/alice < new-password.txt
kessl rm example.com/todo
kessl lock && kessl unlock
kessl vault                                     # default  the default
kessl settings                                  # every setting, its value, and its place
kessl clients                                   # <id>  kessl  full  paired
kessl clients add phone --access full --address http://192.168.1.10:7377
kessl clients rm phone                          # its client token stops working at once
```

An entry is named `<site>/<name>`. When a site has several entries with that name, the command fails and lists their ids, and `<site>/<id>` picks one.

| Exit code | When |
| --- | --- |
| `0` | The command did its work |
| `1` | Every other failure |
| `2` | The arguments or the standard input are not what the command takes |
| `3` | The vault holds no such entry |
| `4` | More than one entry of the site has the name |
| `5` | No PIN came: the server is locked, or you confirmed no new service key |
| `6` | The server refuses the client token or the service key for this request, or a client that reaches the server over the network is not paired |
| `7` | No server answers at the address, or the client has no runtime folder for the socket |

The client picks its vault from `--vault`, then the variable `KESSL_VAULT`, then a file `.kessl` from the current folder upward that holds the name on one line, then `default`. It uses the socket of the vault, unless `--server`, `KESSL_SERVER`, the key `server` of `config.toml`, or its pairing gives the TCP address of a server as a URL. It picks the client token from `--client-token-file`, then `KESSL_TOKEN`, then its pairing. With none, it pairs itself over the socket. The page [docs/cli.md](docs/cli.md) gives every command, every flag, and the JSON of each answer. The file [docs/skills/kessl/SKILL.md](docs/skills/kessl/SKILL.md) is a skill for an agent that uses the client.

### Service keys for agents

An agent that works alone cannot unlock the server. A service key lets it use the vault with no owner there: a request with a service key gets its answer while the server is locked, and the server stays locked for every other client. The agent asks for the key once, or you make it, and you confirm each new key with the PIN:

```sh
kessl service-key add ci                        # asks for the PIN, then prints the service key, once
kessl service-key add deploy --access write
kessl service-key ls                            # ci  read  <id>
kessl service-key rm ci
```

The server asks for the PIN in the window of its pinentry program, also while it is unlocked, and the prompt names the key and its access. The PIN unlocks nothing: a locked server stays locked. A cancel or three wrong PINs make no key, and then the server shows no prompt for 30 seconds. A server with no pinentry program takes the PIN from the client, which asks for it in its terminal.

The access `read` gives `status`, `ls`, `show`, `code`, `derive`, and `gen`. The access `write` adds `add`, `set`, and `rm`. A service key never gives `lock`, `unlock`, the service keys themselves, or the work of the security key.

The agent has the key in the variable `KESSL_SERVICE_KEY`, and the client sends it in place of the client token:

```sh
export KESSL_SERVICE_KEY=AGE-SECRET-KEY-PQ-1...
kessl show example.com/alice                    # the password, also while the server is locked
```

A lock does not stop a service key, and `kessl service-key rm` does. The section [Who can open what](#who-can-open-what) says what a service key gives to whoever holds it.

### Other clients

Every other client pairs too, and then asks the server over HTTP on the socket of the vault. These requests pair a script over the socket, then ask for the state of the server and for a new phrase of six words:

```sh
socket="$XDG_RUNTIME_DIR/kessl/default.sock"
token=$(curl -s --unix-socket "$socket" -d '{"name":"script","access":"full"}' http://localhost/v1/pair | jq -r .token)
curl --unix-socket "$socket" -H "Authorization: Bearer $token" http://localhost/v1/status
curl --unix-socket "$socket" -H "Authorization: Bearer $token" -d '{"recipe":"phrase","words":6,"separator":"-"}' http://localhost/v1/generate
```

## Who can open what

The vault has three layers of keys.

1. **The entry key.** Each entry file has its own entry key, which `age` makes new for that file. It encrypts that one entry.
2. **The server key and the recovery key.** Each entry file has one slot for the server key of each server and one for the recovery key. A slot is a copy of the entry key that one of these keys opens. Any one slot opens the entry.
3. **The PIN and the machine.** The two together open the server key. Nothing opens the recovery key: you keep it offline.

| What | Where it is | What it gives |
| --- | --- | --- |
| The server key | In the file `server.key`, encrypted with the PIN and then sealed to the machine. In the memory of an unlocked server. | Every entry |
| The PIN | With you | The server key, on this machine only |
| The recovery key | With you, offline | Every entry, with `age` alone |
| A client token | In its client, and as a hash in the storage | With the access `full`, the answers of an unlocked server. With `sign`, the answers of its security key, and whether the server is locked. It opens no file. |
| A service key | With the agent that you gave it to. No file holds it. | The answers for entries that its access allows, also from a locked server. With a copy of the storage, it gives the server key. |
| A copy of the storage | Wherever the storage is | No entry, without a service key |

**The server key.** Two things together open it: the PIN and the machine. The PIN encrypts the text of the server key with the `scrypt` recipient of `age`. The command `systemd-creds --user` seals that result, which binds the sealed bytes to the TPM, to the installation, and to the user. So the file `server.key` on another machine opens nothing, and the machine without the PIN opens nothing. The request `POST /v1/lock` drops the server key from memory, and `POST /v1/unlock` with the PIN loads it again. See [ADR-0006](lat.md/adr/0006-the-pin-and-the-machine-open-the-server-key.md).

The variable `KESSL_PIN` is for a machine that must start with no person there. Then the PIN is on the machine, so the machine alone opens the server key. Such a server locks itself after its idle time too, and then it waits for a person, unless it runs with `--lock-after never`.

**The recovery key.** The first start, or the command `init`, prints it once. When the machine or its TPM is gone, the recovery key is the only key that opens the vault. Then the command `kessl server recover` takes it and gives the server a new server key.

**A client token with the access `full`.** The client `kessl` holds one. Whoever holds it and reaches the address of the server gets what the HTTP API gives: the secret of every entry but the credential of a passkey, a signed login with each passkey, a change or a delete of each entry, the list of the clients, a new pairing code, and a lock of the server. An unlock needs the PIN too.

**A client token with the access `sign`.** The bridge holds one. The server takes it for `POST /v1/ctap` and `GET /v1/status` only, and it answers `401` to every other request with it. So whoever holds it and reaches the address of the server gets what a security key gives for a site that the request names: the id of each passkey of that site, a signed login with each one, a new passkey, and a new passkey in place of the one of the same site and user. It gets the secret of no entry, no entry of another kind, and no list of the sites, and it neither locks nor unlocks the server.

Each client has its own client token, so `kessl clients rm` removes one client, and its client token stops working at once. The server keeps only the SHA-256 of each client token and of each pairing code. A client on the machine of the server pairs itself over the socket with no code, because only the user of the server can open it. A client on another machine pairs with a pairing URL, which works once, for ten minutes. See [ADR-0020](lat.md/adr/0020-every-client-pairs-with-its-server.md).

**A service key.** The storage holds one file for each service key, `service-keys/<id>.age`, beside the vault. That file holds the server key, encrypted to the service key. So a request with the service key gives the server what it needs for that one request, and a locked server answers it and stays locked. Whoever holds a service key and reaches the address of the server gets what the access allows: `read` gives the secret of every entry but the credential of a passkey, a code, and a derived key, and `write` also adds, changes, and deletes entries. The access is a rule of the HTTP API: whoever holds a service key and a copy of the storage opens that file with `age` and has the server key. A lock does not stop a service key. Removing it does, and so does a new server key. See [ADR-0013](lat.md/adr/0013-a-service-key-opens-the-vault-with-no-owner-there.md).

The server folder has the mode `0700`, and the file `server.key` in it has the mode `0600`. The pairing file of each client has the mode `0600`. A process that runs as the user of a client can read its client token, and a process that runs as the user of the server can pair over the socket, so the access `sign` limits what a leaked client token of the bridge gives, and not what such a process can do.

**A copy of the storage.** It shows the file `vault/meta.age`, one folder for each site, one file for each entry and for each deleted entry, one file for each service key, and one plain JSON file for each client in `clients/`: its name, its access, and the hash of its client token. So whoever can write to the storage, such as the holder of the keys of an S3 bucket, can add a client, and that client gets what its access gives while the server is unlocked. So it shows how many sites, entries, and service keys the vault has and had, the id of each entry, and the size of each file. The id of a passkey is its credential id. It shows no site name, no entry name, no kind, and no secret. The key of the site hash is in `meta.age`, which is encrypted as every other file.

**The socket.** The server listens on a Unix socket in the runtime folder of its user, which the login closes to every other user. So no other user of the machine sends a request to the server, and no other user puts a socket of their own in its place to take a client token or a pairing from a client. With `--listen`, the server listens on a TCP address too. Then every process that reaches that address can send a request, and TCP has no TLS yet.


## Status and limits

**What the tests check.** Depot CI runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test`. The tests need no TPM and no `/dev/uhid`.

- The vault. Every kind goes the same way through the storage. Every file has a slot for each recipient. A second server key gets its slots, and a server that runs writes for it with no restart. The recovery key alone opens an entry file through plain `age`. The storage shows no site name, and the vault refuses a file that was moved to the folder of another site. A new server key takes the slot of the old one and keeps the other slots, a run that stops halfway loses no file, and a second run finishes it.
- The codes, the derived keys, and every recipe of the generator.
- The HTTP API. A request without a client token gets `401`, and so does a client with the access `sign` for anything but a CTAP request or the state of the server. A pairing code works once, for ten minutes, a pairing with no code works only over the socket, and the storage keeps no client token and no pairing code. A removed client stops working at once. A locked server with no prompt refuses every request for an entry with a client token, and a vault with a PIN unlocks only with the PIN. A locked server with a prompt asks for the PIN, shows one prompt at a time, and goes on with the same request. Every kind goes through every route for an entry.
- The idle lock, with a clock that the tests move. A server locks itself after its idle time, only a use of an entry starts that time again, and the timer of the binary locks an idle server when no request comes.
- The service keys. Each new service key needs the PIN of the owner, while the server is locked and while it is unlocked, and the PIN unlocks nothing. A cancel or the third wrong PIN makes no key. A server with no prompt takes the PIN in the request. A server that never held the server key answers a request with a service key, and it stays locked for a client token. The access `read` adds, replaces, and deletes no entry. A service key gets `401` for a lock, an unlock, a CTAP request, and the service keys themselves, and for every request after it is removed. A use with a service key does not start the idle time again.
- The passkey logic, with CTAP requests that the tests build as a browser does. An independent verifier accepts the signatures of ML-DSA-65, EdDSA, and ES256 passkeys. A passkey gives the same PRF output after a restart, and it signs nothing for another site.
- The bridge, on a device in memory and against a fake server. A request of several packets reaches the server as one body. An answer of 92 packets comes back complete and in order. A server that is down or does not answer gives the browser an error. While the server works, the bridge sends keepalive packets, and a cancel of the browser ends the call.
- The server binary and the client, with a `systemd-creds` of the test that seals nothing. The first start makes the vault and listens unlocked. A later start is locked until `kessl unlock` gives the PIN, or until a pinentry program of the test gives it for a request. The first command of the client pairs it over the socket, and a client in a second config folder pairs with a pairing URL alone. The commands `recover` and `rotate` give a server a new server key, and then its old server key opens nothing, its clients stay paired, and a second server goes on. The command `pin` changes the PIN and keeps the server key.

**Not proven yet.**

- A login in a real browser. No test runs a browser.
- The bridge on a real `/dev/uhid`. One test covers it, and `cargo test` skips it because it needs the device.
- The questions for the PIN and for the recovery key in a terminal, and a real pinentry program. No test runs a terminal.

Two more tests need a real machine, and `cargo test` skips them too: the commands `init` and `run` with `systemd-creds` and a TPM, and a storage with the S3 API.

**Limits.**

- kessl runs on Linux only. The bridge needs `/dev/uhid`, and the server binary seals the server key with `systemd-creds`.
- An unlocked server asks for no touch and no security key PIN on a login. See [ADR-0003](lat.md/adr/0003-an-unlocked-server-answers-without-asking.md).
- An unlocked server locks itself after its idle time, and on a host with no timer the server key stays in memory until the next request. See [ADR-0009](lat.md/adr/0009-an-unlocked-server-locks-itself-after-idle-time.md).
- A server listens on a Unix socket that only its user can open. With `--listen`, it listens on a TCP address too, and TCP has no TLS yet: every secret crosses the network in plain text. See [ADR-0014](lat.md/adr/0014-a-server-listens-on-a-unix-socket-and-on-tcp-only-when-asked.md).
- The list of paired clients is plain JSON in the storage, so whoever can write to the storage can add a client. See [ADR-0020](lat.md/adr/0020-every-client-pairs-with-its-server.md).
- The server answers the requests for entries and the CTAP requests one at a time.
- The bridge is the only client in this repo. Every other use of an entry is an HTTP request.
- The security key refuses the reset command, credential management, and every request for a security key PIN, and the bridge refuses U2F messages. The HTTP API deletes a passkey.
- The use counter of a passkey is always zero. See [ADR-0004](lat.md/adr/0004-passkey-use-counters-are-always-zero.md).
- The ML-DSA passkeys need the feature `experimental-ml-dsa` of soft-fido2.
- A copy of the storage from before `recover` or `rotate` still opens with the old server key.

## What it builds on

kessl wraps existing crates and has no cryptography of its own.

| Crate or tool | What kessl uses it for |
| --- | --- |
| [soft-fido2](https://github.com/pando85/soft-fido2) | The passkey logic: CTAP, the signatures, `hmac-secret`, CTAPHID, and the device on `/dev/uhid` |
| [age](https://github.com/str4d/rage) | The encryption of every file, with post-quantum recipients |
| [object_store](https://github.com/apache/arrow-rs-object-store) | The storage: a local folder, or the S3 API |
| [axum](https://github.com/tokio-rs/axum) | The HTTP server |
| [totp-rs](https://crates.io/crates/totp-rs) and [hkdf](https://crates.io/crates/hkdf) | The codes and the derived keys |
| `systemd-creds` | The seal of the server key |

## License

Every crate is under the [Apache License 2.0](LICENSE) but `kessl-fido`, which links soft-fido2 for the passkey logic and the bridge, and is under the [AGPL 3.0](crates/kessl-fido/LICENSE), as [ADR-0026](lat.md/adr/0026-only-the-code-on-soft-fido2-is-under-the-agpl.md) says. A build with the cargo feature `passkey` or `bridge` links `kessl-fido`, so it is under the AGPL 3.0 as a whole, as the release binary, the Nix package, and the Worker are, and every other build is under the Apache License 2.0.
