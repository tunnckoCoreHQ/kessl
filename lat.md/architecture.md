# Architecture

A server holds the encrypted entries and answers requests, and a client asks a server. This page says what each crate owns, how a request flows, and the contracts between the parts.

The root `GLOSSARY.md` owns the terms, and the page [[docs/api.md]] owns the HTTP API of the server.

## System overview

A server holds the vault and answers over HTTP. A client holds no slot and opens no entry. An agent sends a service key in the place of a client token.

A server holds the vault in a storage that it reaches through four operations: get, put, list, and delete. Each entry is one encrypted file. A server starts locked, and an unlock loads its server key. The unlock needs the PIN when the vault has one. While the server is unlocked, it opens the entries with its server key and answers without asking the owner. While it is locked, a request for an entry makes it ask its owner for the PIN with the prompt of its host. With the right PIN it unlocks and goes on with the same request. With no prompt, it refuses. A request with a service key gets its answer while the server is locked, and it shows no prompt. An unlocked server locks itself after its idle time with no use of an entry.

A client holds no slot and opens no entry. Every client pairs with a server once, and then it sends each request with its own client token. The server returns a value, a code, a derived key, or a signature. The access of a client says what its client token is good for: `full` for every request, and `sign` for the requests of a security key and the state of the server. A client on the machine of its server pairs itself over the socket of the vault, with no pairing code. A client on another machine pairs with a pairing URL. The bridge is the first client with the access `sign`: the computer sees it as a security key, and it passes each request of a browser to the server.

An agent is a client that sends a service key in place of a client token. The agent asks for the service key once, with the access `read` or `write`, and the owner confirms it with the PIN. After that the server answers the agent with no owner there, also while it is locked, and it stays locked for every other client.

Every kind of entry goes the same way through the storage and the encryption. A kind decides only what the secret holds and what the server does with it.

## Component map

Each component has one location and one job. The server library holds the state and the HTTP API, and each host gives it the parts that touch the machine.

| Component | Location | Responsibility |
|-----------|----------|---------------|
| Vault | [[crates/kessl-core/src/vault.rs]] | Entries, kinds, slots, the storage layout, the service keys, the copy between two storages, the generator, the codes, and the derived keys |
| Server state | [[crates/kessl-server/src/server.rs]] | `Server`, `init`, `join`, `replace_server_key`, the locked and unlocked state, the idle lock, the PIN that confirms a new service key, and what a request sent: the client token of a paired client, or a service key |
| Paired clients | [[crates/kessl-server/src/clients.rs]] | `Clients`: the list of paired clients in the storage, the pairing codes, the pairing over the socket, and the access of a client token |
| HTTP API | [[crates/kessl-server/src/api.rs]] | The `axum` router, what each access and each service key is good for, the handlers, and the error codes |
| Passkey logic | [[crates/kessl-fido/src/passkey.rs]] | `SecurityKey` on `soft-fido2-ctap`: what a browser sees. It has no vault, no HTTP, and no `async`. The module `passkey` of `kessl-fido`, which the server links with its cargo feature `passkey`, off by default. |
| Session | [[crates/kessl-server/src/session.rs]] | One CTAP request: load the passkeys of the site, run the request, store, answer. Only with the cargo feature `passkey`: without it, `POST /v1/ctap` and an entry of the kind `passkey` get `501` with `no_passkeys`. |
| Key protection | [[crates/kessl-server/src/protection.rs]] | The trait `KeyProtection` |
| Clock | [[crates/kessl-server/src/clock.rs]] | The trait `Clock` |
| Prompt | [[crates/kessl-server/src/prompt.rs]] | The trait `Prompt`, its `Reason`, and its `Answer` |
| Server commands | [[crates/kessl-cli/src/server_command.rs]] | The commands `init`, `run`, `join`, `add-server`, `recover`, `rotate`, `pin`, `copy`, and `clients` of `kessl server`, the flags, the storage, the PIN of a new vault, and the timer of the idle lock. The cargo feature `server` of `kessl-cli` gives them, and it is off by default. |
| Linux machine | [[crates/kessl-server/src/machine.rs]] | `SystemdCreds`, `SystemClock`, and the listeners: the socket of the vault, and a TCP address |
| Pinentry | [[crates/kessl-server/src/pinentry.rs]] | `Pinentry`, the prompt of a Linux machine: it runs a pinentry program |
| Worker | [[crates/kessl-server/src/cloudflare.rs]] | The startup on Cloudflare Workers, built only for `wasm32-unknown-unknown`: the fetch handler, the Durable Object `VaultServer`, `WorkerSecret`, `WorkerClock`, and the route `POST /v1/init` |
| R2 storage | [[crates/kessl-server/src/cloudflare/storage.rs]] | `R2Storage`: the storage of the Worker, on an R2 bucket |
| Client module | [[crates/kessl-core/src/client.rs]] | The module `client` of `kessl-core`, only for Unix. `Address`: where a client finds a server, and the `ureq` agent that reaches it over a Unix socket or over TCP. `Pairing`, `pair`, `pair_here`, `pairing_file`, and `pairing_url`: the pairing that a client keeps |
| Bridge library | [[crates/kessl-fido/src/bridge.rs]] | The module `bridge` of `kessl-fido`: the loop over the CTAPHID packets on `soft-fido2-transport`, and the calls to the server |
| Bridge command | [[crates/kessl-cli/src/bridge_command.rs]] | The command `kessl bridge` of the binary `kessl`: the settings, the command `pair`, the pairing, the address of the server, and the device on `/dev/uhid`. The cargo feature `bridge` of `kessl-cli` gives it and the bridge library on Linux, and the feature is off by default. |
| CLI | [[crates/kessl-cli/src/main.rs]] | The commands of `kessl` over the HTTP API. The page [[docs/cli.md]] gives its contract. |
| Settings | [[crates/kessl-core/src/settings.rs]] | The module `settings` of `kessl-core`: the names of the settings, the order of the places that give a value, the config file, and the settings of a program on a Linux machine. The page [[docs/settings.md]] gives its contract. |

The server library takes its storage, its key protection, its clock, its prompt, the PIN, and the server keys and the recovery key as values. It keeps the paired clients in the same storage as the vault. Outside the module of the Worker, the library starts no process, no timer, and no task, opens no socket, and reads no file, no clock, no variable, and no terminal, so the same router runs on another host with a different startup. The module `vault` of `kessl-core` takes the current time from its caller.

The crate `kessl-server` is a library with two hosts, and the target picks the one that builds: the pieces of a Linux machine in the module `machine`, which the command `kessl server` runs, and the Worker in the module `cloudflare` on `wasm32-unknown-unknown`. The Worker is in the library, because `worker-build` makes a Worker from a library. See [[0022-the-worker-is-the-server-crate-built-for-webassembly]] and [[0025-the-server-crate-is-a-library-and-kessl-server-runs-it]].

The host also says how the requests of each listener come. [[crates/kessl-server/src/server.rs#Server#router]] takes a [[crates/kessl-server/src/server.rs#Via]]: `Via::Socket` for the socket of the vault, and `Via::Network` for a TCP address and for the Worker. The router puts it in the extensions of each request, before the token check, so a handler can tell a request of the user of the server from a request over the network. The handler [[crates/kessl-server/src/api.rs#pair]] reads it: a client pairs with no pairing code only over the socket.

## Storage

The vault is a tree of `age` files in an `object_store` storage. A URL picks the storage: a local folder, the memory of the process, or a storage with the S3 API.

The function [[crates/kessl-core/src/vault/storage.rs#storage_from_url]] makes the storage from a URL: `file:///folder` is a local folder, `memory:///` is the memory of the process, and `s3://bucket/folder` is a storage with the S3 API. The S3 API needs the cargo feature `s3`, and it takes its settings from the environment variables of the process by their `object_store` names, such as `AWS_ACCESS_KEY_ID`.

```
vault/
  meta.age
  <site hash>/
    <entry id>.age       # an entry, or the delete mark of one
service-keys/
  <service key id>.age
clients/
  <client id>.json
```

- Every file under `vault/` and `service-keys/` is an `age` file in the binary format, encrypted to every recipient of the vault. Each recipient is one slot. The recipients are `age::pq` recipients.
- `meta.age` holds this JSON: `{"version": 1, "site_key": "<base64 of 32 random bytes>", "recipients": ["age1pq1...", "..."]}`. The recipients are the server key of each server and the recovery key. `Vault::create` writes the file only when the storage holds none. A storage that holds one gives `Error::VaultExists`.
- The site hash is the lowercase hex of the first 16 bytes of HMAC-SHA-256 with the site key over the site as UTF-8.
- `Entry::new` makes an entry id of 32 lowercase hex characters from 16 random bytes. The id of a passkey is the lowercase hex of its credential id. The vault takes any id that is lowercase hex and not empty, and it refuses every other id with `Error::InvalidId`.
- An entry counts only at the path that its own site and id give. A file that someone moved in the storage gives `Error::InvalidFile`, and so does a file with a version other than 1.
- The files under `clients/` are plain JSON. The section [[architecture#Key abstractions#The paired clients]] gives them.

The recovery key opens any file with the `age` format alone, without kessl.

### Entry files

An entry file holds the site, the name, the times, and the secret of one entry. A delete mark takes its place at the same path.

```json
{
  "version": 1,
  "id": "9f2c...",
  "site": "example.com",
  "name": "alice",
  "created": 1766188800,
  "updated": 1766188800,
  "secret": { "kind": "password", "username": "alice", "password": "..." }
}
```

- `Vault::delete` puts a delete mark in place of the entry file, at the same path, so a copy from another storage does not bring the entry back. A mark holds this JSON, with the time of the delete in seconds since the Unix epoch: `{"version": 1, "id": "9f2c...", "site": "example.com", "deleted": 1766188860}`.
- The time of a mark is never older than the `updated` of the entry that it deletes, and an entry that takes the place of a mark gets an `updated` later than the mark, also when the clock of another server is ahead. The vault writes the mark with the same condition as an entry, and it reads again an entry that another writer changed at the same moment.
- `Vault::get` of a marked entry and `Vault::delete` of it give `Error::NotFound`, and no list shows it. `Vault::put` of a new entry takes the place of a mark, so a passkey that the owner deleted can come back with its own id. No mark is ever removed.

The storage code in [[crates/kessl-core/src/vault/layout.rs]] knows no kind: [[crates/kessl-core/src/vault/layout.rs#Vault]] takes any secret that turns to and from JSON. The kinds are the variants of [[crates/kessl-core/src/vault/secret.rs#Secret]].

### The recipients

A recipient is the public text of a key pair. Giving a recipient its slots writes `meta.age` first, then every file again for the new list.

[[crates/kessl-core/src/vault/keys.rs#KeyPair#recipient]] gives the recipient of a key pair. `Vault::add_recipient` in [[crates/kessl-core/src/vault/layout.rs]] gives a recipient its slots: it writes `meta.age` with the recipient in its list, and then every file again for that list. It refuses a text that is no recipient with `Error::InvalidRecipient`. A recipient that is in the list already stays there once, and the vault still writes every file again. So a run that stopped halfway is finished by a second run.

`meta.age` is the first file that changes, because an open vault reads the list from it. `Vault::put` looks at `meta.age` before it writes a file and again after it, with the tag that the storage gives for the file. When the tag changed, the vault reads the list again, and it writes its file again for the new list. So a server that runs needs no restart, and it leaves no file that a new recipient cannot open. A recipient that gets its slot between the first look and the write is the reason for the second look: the command listed the files before that file was there.

`Vault::open` with a key pair that has no slot gives `Error::NoSlot`.

### Two writers

Two servers can write to one storage, and a command can write beside a server that runs. So the vault writes a file only when the storage still holds the file that it read.

The function [[crates/kessl-core/src/vault/layout.rs#write]] puts a new file with `PutMode::Create` and a changed file with `PutMode::Update` of `object_store`, which names the file that the writer read by its tag and its version.

- An entry that `Vault::get` or a list gave keeps the name of its file. `Vault::put` of that entry gives `Error::Changed` when another writer changed the file since. The caller reads the entry again and repeats its change. `Vault::code` does this for the counter of a `hotp` entry, so two servers never give the code of one counter. The handler [[crates/kessl-server/src/api.rs#replace_entry]] does it for a replacement.
- `Vault::put` of a new entry gives `Error::Exists` when the path already holds an entry. When the list of recipients changes during a write, `Vault::put` writes the file again for the new list, and a file that another writer changed before that second write counts as written.
- `Vault::add_recipient` writes `meta.age` and every file this way too, and it reads again a file that a server changed at the same moment. So a server can change an entry during the command.
- A storage must take both kinds of put, and it must give a tag or a version for each file. The storage of the memory and a storage with the S3 API do. `object_store` has no `PutMode::Update` for a local folder, so `Folder` in [[crates/kessl-core/src/vault/storage.rs]] gives it on Unix: each write takes a lock of the operating system on the folder, compares the tag of the stored file, and then writes. The lock holds between two processes on one folder. The tag of a local file is its inode, its time, and its size, so `Folder` gives each file that takes the place of another a later time: one microsecond later, or one second later on a file system that keeps whole seconds.

### The file of a service key

Each service key has one file in the storage beside `vault/`, which gives the server key to whoever holds the service key. So a server on any host finds it.

The code is in [[crates/kessl-core/src/vault/service_keys.rs]]. The folder of the server's own files holds no service key.

- The service key is a key pair of `age::pq`, as the server key and the recovery key are. Its text starts with `AGE-SECRET-KEY-PQ-1`, and no file holds it.
- The file is an `age` file with a slot for the service key and a slot for each recipient of the vault. So the service key alone opens it, and the server key opens it for a list.
- The file holds this JSON: `{"version": 1, "name": "ci", "access": "read", "created": 1766188800, "server_key": "AGE-SECRET-KEY-PQ-1..."}`. The `server_key` is the text of the server key.
- The id is the lowercase hex of the first 16 bytes of SHA-256 over the public text of the service key, which starts with `age1pq1`. A request holds only the service key, and the id gives the path of its file.
- `Vault::add_service_key` makes the key pair and writes the file. It refuses a name that a service key already has with `Error::NameTaken`.
- `Vault::open_with_service_key` reads the file with the service key and opens the vault with the server key in it. It gives `Error::NoServiceKey` for a key with no file, for a file with no slot for the key, and for a file whose server key no longer opens the vault. So a new server key makes every service key useless.
- `Vault::service_keys` lists the files that the server key opens, the oldest first, and `Vault::remove_service_key` deletes one file.
- With two servers on one vault, the file holds the server key of the server that made the service key, and every server answers a request with it. A server that got its slot after that does not list the service key: the owner manages it on the server that made it.

The access is a rule of the HTTP API and not of the encryption. A service key and a copy of the storage together give the server key, and so every entry, whatever the access is. See [[0013-a-service-key-opens-the-vault-with-no-owner-there]].

## Kinds

A kind says what the secret of an entry holds and what the server does with it. Each kind is a variant of `Secret`, and no storage code knows it.

| Kind | Secret | What the server does on request |
|------|--------|--------------------------------|
| `note` | `text` | Returns the text |
| `api_key` | `key` | Returns the key |
| `password` | `username` (optional), `password` | Returns them |
| `totp` | `key` (base32), `digits`, `period`, `algorithm` | Returns the current code |
| `hotp` | `key` (base32), `digits`, `counter`, `algorithm` | Returns the code of the counter, then stores the counter plus one |
| `passkey` | `credential` (base64 of the CBOR bytes of the `soft-fido2-ctap` credential) | Signs a login and gives a PRF output |
| `seed` | `seed` (base64 of 32 random bytes) | Returns a derived key for a context |

- The codes are in `Vault::code` in [[crates/kessl-core/src/vault/uses.rs]]. A code has from 6 to 8 digits. The `algorithm` is `sha1`, `sha256`, or `sha512`. The key can be in lowercase, in groups with spaces, or with padding, and a key under 128 bits is accepted.
- The derived keys are in `Vault::derive_key`: HKDF with SHA-256 over the seed, with no salt, and with the context as the info. A derived key has 8160 bytes at most.
- The generator is [[crates/kessl-core/src/vault/generator.rs#generate]]. It makes a new secret from a [[crates/kessl-core/src/vault/generator.rs#Recipe]] and stores nothing. The page [[docs/api.md]] lists the recipes.

## Data flow

Data moves in one direction through each request. The diagrams name the function at each step.

### A passkey login in a browser

The browser talks CTAP to the bridge, the bridge passes each request to the server, and the server signs with a passkey from the vault.

```
Website asks the browser for a passkey
  → Browser sends a CTAP request to the security key it sees
    → Bridge (crates/kessl-fido/src/bridge.rs, run) reads the CTAPHID packets from /dev/uhid
      → POST /v1/ctap on the server, over the socket of the vault, with the client token of the bridge
        → require_token (api.rs) reads the client from the storage, and checks that its access is good for the request
        → ctap (api.rs) takes the mutex of the unlocked state
          → session::answer reads the site with passkey::site_of
            → Vault::list loads the passkeys of the site
              → SecurityKey::answer runs the request on soft-fido2-ctap
            ← Vault::put stores each new passkey
        ← Server returns the CTAP response
      ← Bridge writes the response as CTAPHID packets
    ← Browser gives the result to the website
```

Creating a passkey goes the same way. The server stores the new passkey as an entry before it answers. The name of that entry is the user name that the website gave, or an empty text.

### A request for any other entry

A client sends its client token, and the server answers from the vault of its unlocked state.

```
Client → HTTP request over the socket of the vault, with the client token
  → lock_if_idle (api.rs) locks the server when its idle time is over
  → require_token (api.rs) reads the client from the storage, and checks that its access is `full`
    → The handler takes the vault from the mutex of the unlocked state
      → Vault finds the folder of the site by its site hash
        → Vault opens the entry file with the server key
          → The handler calls Server::start_idle_time, so the idle time starts again
  ← Server returns the secret, a code, or a derived key
```

### A request with a service key

An agent sends a service key, and the server opens the vault for that one request. The unlocked state does not change.

```
Agent → HTTP request with a service key
  → require_token (api.rs) asks Server::bearer (server.rs) what the request sent
    → Vault::open_with_service_key reads service-keys/<id>.age with the service key
      → The file gives the server key, and Vault::open opens the vault with it
    ← Bearer::ServiceKey holds that vault and the access of the service key
  → require_token checks the request against service_key_access (api.rs)
    → The handler takes the vault of the request with Server::vault_for, and the mutex of the unlocked state
  ← Server returns the secret, a code, or a derived key
```

The vault of the request leaves the memory with the request, and the server key in it too. So a locked server stays locked.

## Contracts

These are the promises between the parts: the HTTP API, the bridge and the server, a client and the address of a server, the pairing, and what a browser sees.

### The HTTP API of the server

The page [[docs/api.md]] gives every route, every answer, and every error code.

### The bridge and the server

The bridge sends each CTAPHID `CBOR` message to `POST /v1/ctap`, and it turns the HTTP status of the answer into CTAPHID packets for the browser.

- The bridge sends `POST /v1/ctap` with the body of one CTAPHID `CBOR` message: the CTAP command byte, then the CBOR parameters. The content type is `application/octet-stream`.
- The server answers `200` with the CTAP response: the status byte, then the CBOR data.
- Each call to the server runs on a thread of its own, in [[crates/kessl-fido/src/bridge.rs#Server#call]]. While a call runs, the bridge sends a CTAPHID keepalive packet with the status "processing" on the channel of the request every 100 milliseconds, and every other packet runs as usual. Chromium drops a security key that writes no packet for 20 seconds, so the keepalive packets keep the browser waiting while the owner types the PIN in the prompt of a locked server. A CTAPHID cancel on that channel ends the call: the bridge closes the connection with `ureq::Agent::shutdown`, and it gives the browser the CTAP status `KeepaliveCancel`. The server then drops the request, and the prompt of that request goes away.
- The server answers `202` with no body when the security key stays silent. The bridge then writes no answer, and the channel of the request is silent: the keepalive packets of the bridge go on with the status "user presence needed". Only a CTAPHID cancel on that channel ends the silence. Then the bridge gives the browser the one byte `0x2D` as the data of a CTAPHID `CBOR` answer, which is the CTAP status `KeepaliveCancel`. Every other packet runs as usual, and several channels can be silent at once. The bridge acts on the HTTP status alone.
- A silence has no deadline. When a touch request fails or its keepalive packets stop, Chromium ends the login for every security key of the computer. So only the cancel of the browser ends a silence, and a browser that stops without a cancel leaves its channel silent until the bridge stops.
- On any other answer, and when the server does not answer in two minutes, the bridge gives the browser the one byte `0x7F` as the data of a CTAPHID `CBOR` answer. So the browser reads it as the CTAP status `CTAP1_ERR_OTHER`, and not as a CTAPHID error.
- The bridge passes only CTAPHID `CBOR` messages to the server. The CTAPHID handler of `soft-fido2-transport` answers `INIT` and `PING` itself. The bridge refuses every other command, such as a U2F `MSG` message, with a CTAPHID error and without a call to the server.
- An answer of the server that is too long for CTAPHID gives the CTAPHID error `0x7F`.
- The bridge holds only its pairing: the address of the server and its client token, with the access `sign`. The server takes the access `sign` for `POST /v1/ctap` and `GET /v1/status` only, so the bridge gets the secret of no entry, and it neither locks nor unlocks the server. See [[0020-every-client-pairs-with-its-server]].
- The bridge and the client use no HTTP proxy. [[crates/kessl-fido/src/bridge.rs#Server#new]] and [[crates/kessl-cli/src/server.rs#Server#new]] turn off the proxy of `ureq`. So they ignore the variables `ALL_PROXY`, `HTTPS_PROXY`, and `HTTP_PROXY`, and their lowercase forms. The HTTP of a TCP address has no TLS, so an HTTP proxy would get the pairing code, the client token, the PIN, and every secret in plain text. The function `send` in [[crates/kessl-core/src/client/pairing.rs]] turns off the proxy too.

### A client and the address of a server

The module `client` of `kessl-core` owns how the bridge and the client `kessl` find a server and reach it. An address is the socket of a vault or a TCP address.

The type [[crates/kessl-core/src/client.rs#Address]] has two forms. See [[0014-a-server-listens-on-a-unix-socket-and-on-tcp-only-when-asked]].

- [[crates/kessl-core/src/client.rs#Address#of]] gives the address from the settings of the bridge or of the client, and from its pairing. A value of the setting `server` from a flag, a variable, or the config file is `Address::Url`: a TCP address as a URL, such as `http://192.0.2.7:7377`. TCP has no TLS yet. With no such value, a pairing that names a server gives its address, also on a machine with no runtime folder.
- With neither, the address is `Address::Socket`: the socket of the vault that [[crates/kessl-core/src/settings/machine.rs#Machine#socket]] gives, `$XDG_RUNTIME_DIR/kessl/<name>.sock`. The server listens on the same path. Without `XDG_RUNTIME_DIR`, or with an empty one, the bridge and the client stop with an error. They use no other folder, because another user can make a folder in a shared place first.
- [[crates/kessl-core/src/client.rs#Address#agent]] gives the `ureq` agent for the address, with the settings of its caller: the timeout, and no proxy. [[crates/kessl-core/src/client.rs#Address#url]] gives the URL of one path of the HTTP API. The HTTP API is the same over both forms.
- `ureq` has no transport over a Unix socket. The module [[crates/kessl-core/src/client/socket.rs]] gives it one, on the transport traits of `ureq::unversioned`, which can change in a minor version of `ureq`. Each request connects to the socket again, so no request goes to the connection of a server that stopped. The transport gives `ureq` a shutdown handle for each connection, so `ureq::Agent::shutdown` closes a connection over the socket as it closes one over TCP, also while a read waits. The transport asks no name server, and it ends a read or a write at the timeout of the agent.

### The pairing of a client

Every client pairs with a server once, in the same way on every host, and keeps what pairing gave it: the address of the server and its client token.

See [[0020-every-client-pairs-with-its-server]].

```
On the machine:   the first request of kessl or kessl bridge with no pairing
                    → kessl_core::client::pair_here sends POST /v1/pair with {"name", "access"} over the socket
                      → pair (api.rs) sees Via::Socket, and Clients::pair_here writes the new client
                    ← the client and its client token
From another one: kessl server clients add, or kessl clients add, with --address
                    → Clients::pairing_code writes clients/<id>.json with the hash of the pairing code
                    ← the pairing URL http://<address>/#<pairing code>, and a QR code on a terminal
                  kessl pair <url>, or kessl bridge pair <url>, on the other machine
                    → kessl_core::client::pair sends POST /v1/pair with {"code"} and no client token
                      → Clients::pair checks the code, and writes the hash of a new client token in its place
                    ← the client and its client token
Then:             Pairing::write keeps {"server", "token", "id", "name", "access"} in the pairing file
Each request:     Authorization: Bearer <client token> → require_token → Clients::access_of
```

- A client on the machine of its server pairs itself on its first request: `kessl` with the access `full`, and the bridge with `sign`, with the names `kessl` and `kessl-bridge`. The command `kessl bridge` pairs with the name `kessl-bridge`, so the pairings that bridges keep stay good. See [[0021-the-bridge-is-a-command-of-the-binary-kessl]]. Only the user of the server can open the socket, so this pairing needs no code. Over the network, the server refuses it.
- The pairing file of a program is `$XDG_CONFIG_HOME/kessl-client/<vault>/<program>.json`, or the same under `$HOME/.config`: `kessl.json` for the client `kessl`, and `kessl-bridge.json` for the bridge. The function [[crates/kessl-core/src/client/pairing.rs#pairing_file]] gives it. It is not the folder of a server, so a client needs no server on its machine. The folder has the mode `0700`, and the file has the mode `0600`. A new pairing of the same program and vault replaces the file. The field `server` is `null` for a pairing over the socket, so that client finds the socket again.
- A pairing URL is the address of the server, then `/#` and the pairing code. A browser sends no fragment of a URL to a server, so a pairing URL that someone opens in a browser gives the code to nobody. The function [[crates/kessl-core/src/client/pairing.rs#pairing_url]] makes it, and [[crates/kessl-core/src/client/pairing.rs#pair]] reads it. `pair` refuses a text with no `#`, with no code, or with an address that does not start with `http://` or `https://`, and its error quotes no part of the text.
- The address in a pairing URL is the TCP address of the server as the new client reaches it: `--address`, or for `kessl server clients add` the setting `listen`. A client on the same machine pairs over the socket, so the commands ask for an address that a client of another machine reaches.
- A host with no socket, such as the Worker, gives the pairing code of the first client, with the access `full`, when it makes the vault. The page [[docs/workers.md]] says how.

### What a browser sees

These facts hold for every request, and Chromium needs each one. The function [[crates/kessl-fido/src/passkey.rs#config]] sets them.

- The security key has no security key PIN, and it reports built-in user verification that is always on: the options `rk`, `up`, `uv`, and `alwaysUv` are true. While the server is unlocked, user presence and user verification are always given. So a browser asks for no security key PIN, and the PRF output of a passkey never changes.
- It lists the extensions `credProtect` and `hmac-secret`, and the PIN/UV protocol 2 for the key agreement that `hmac-secret` needs.
- It lists the algorithms ML-DSA-65, ML-DSA-44, EdDSA, and ES256, in this order. The website picks by its own order.
- Every passkey is stored in the vault and is discoverable.
- The security key gives no answer to two requests, because a security key that nobody touched says nothing: a login that asks for user presence and finds no passkey in the vault, and the touch request of Chromium. Chromium keeps a security key that sends keepalive packets, and it sends CTAPHID cancel when the login ends. See [[0007-a-security-key-that-nobody-touched-says-nothing]].
- Chromium reads the answer `NoCredentials` to a login that asks for user presence as a touch, and it ends the login for every security key of the computer. Then a passkey on a phone or on another security key cannot log in. The function [[crates/kessl-fido/src/passkey.rs#is_login_with_presence]] reads the option `up` of the request.
- The touch request is a `makeCredential` for the site `.dummy`, and [[crates/kessl-fido/src/passkey.rs#is_touch_request]] finds it. Chromium sends it only to report a failure after the touch: after probes that found no passkey, and when the security key cannot run the request of the website. It sends every request that the security key can run directly, so no touch is needed to pick the security key.
- A probe keeps its answer. A probe is a login with `up` false, and Chromium expects `NoCredentials` for it at once. Chromium probes when the website lists two or more passkeys, because the security key reports no `maxCredentialCountInList`. After probes that find no passkey, it sends the touch request.
- The use counter of a passkey is always zero. See [[0004-passkey-use-counters-are-always-zero]].
- A new passkey is marked as able to be backed up, because the recovery key and a second server can open it.
- The security key runs five requests: `getInfo`, `makeCredential`, `getAssertion`, `getNextAssertion`, and the `clientPIN` subcommand that gives the key agreement. The function [[crates/kessl-fido/src/passkey.rs#runs]] refuses every other request with the one status byte `OperationDenied`: the reset command, credential management, and every other `clientPIN` request. The HTTP API deletes entries.
- A login with several passkeys of one site answers with the newest one. The function `write_credential` in [[crates/kessl-fido/src/passkey.rs]] gives a new passkey the time of its request as its creation time. The browser reads the others with `getNextAssertion` and shows its own list. A `getNextAssertion` is refused when it comes more than 30 seconds after the request before it.
- An answer for an ML-DSA-65 passkey has up to 92 CTAPHID packets. The bridge waits one millisecond after each packet that it writes, because the kernel keeps at most 63 unread packets of the bridge for a browser and drops the rest.
- The bridge looks for a packet of the browser every millisecond, because the kernel keeps at most 31 unread packets of a browser for the bridge and drops the rest.

## The server on a machine

The command `kessl server` is the startup of the server library on a Linux machine: it makes the vault, seals the server key, and listens on the socket of the vault.

### Making a vault

The command `kessl server` makes a vault with `kessl server init`, or with a `kessl server run` that finds no file `server.key`. Each vault it makes has a PIN.

The function [[crates/kessl-cli/src/server_command.rs#make_vault]] does both. It stops with an error when `server.key` is already in the folder. The function [[crates/kessl-cli/src/server_command.rs#new_pin]] takes the PIN of the new vault from the variable `KESSL_PIN`, else from a prompt without echo that asks twice. It refuses a PIN under 4 characters with [[crates/kessl-server/src/server.rs#check_pin]], before the command makes a file. With no variable and a standard input that is no terminal, the command stops with one line that says to run `kessl server init` in a terminal, and it makes no file. So `kessl server` makes no vault without a PIN.

The function [[crates/kessl-server/src/server.rs#init]] makes the server key and the recovery key, seals the server key, and then writes `vault/meta.age`. A new vault has no client: a client on the machine pairs itself over the socket, and a host with no socket gives a first pairing code. It takes the PIN as a value, and the host decides if the vault has one. With a PIN, [[crates/kessl-core/src/vault/keys.rs#KeyPair#to_pin_file]] encrypts the text of the server key with the `scrypt` recipient of `age`, and the key protection seals that file. With no PIN, the key protection seals the text of the server key itself, so the key protection alone unlocks: the Worker takes this path, because no person is there to give a PIN. The function [[crates/kessl-server/src/server.rs#server_key_in]] tells the two apart by the unsealed bytes: [[crates/kessl-core/src/vault/keys.rs#KeyPair#is_pin_file]] is true for an `age` file. The seal comes first, so a key protection that fails leaves no vault that no server can open. The command prints the recovery key on the standard output, once. The recovery key is a text that starts with `AGE-SECRET-KEY-PQ-1`.

### Running

The command `kessl server run` listens on the socket of the vault until Ctrl-C. A server with a vault starts locked, and the idle lock locks it again.

The command `kessl server init` stops after it made the vault. After `kessl server run` made a vault, it unlocks with the PIN of that vault. With a vault in its folder, it starts locked. Then `POST /v1/unlock` unlocks it, and so does the PIN that the owner types in the prompt. When the variable `KESSL_PIN` holds the PIN, it unlocks at its start, and a wrong PIN in the variable stops the command.

The command `kessl server run` gives the server its idle time. It is the setting `lock-after`: the flag `--lock-after`, then the variable `KESSL_LOCK_AFTER`, then the key `lock-after` of the config file, and else it is 10 minutes. The value is a number with a unit, such as `30m` or `8h`, which the crate `humantime` reads, and it is one second at least. The value `never` gives a server with no idle lock. A variable that is empty counts as not set. A value that the command cannot read stops it with an error before it reads a file.

The server looks if its idle time is over only when a request arrives. So the command also starts the task [[crates/kessl-cli/src/server_command.rs#idle_timer]], which calls [[crates/kessl-server/src/server.rs#Server#lock_if_idle]] once each second. On a Linux machine the server key leaves the memory one second after the idle time at the latest, also when no request comes. The task writes one line to the standard error when it locks the server. The clock is the system clock, so the time that a machine sleeps counts as idle time.

### Settings and folders

The server takes six settings, and every program finds its folders from the vault name. The page [[docs/settings.md]] gives the names, the order, and the defaults.

The server takes `vault`, `dir`, `store`, `listen`, `lock-after`, and `pinentry`. The command `run` alone takes the last two. Each one comes from its flag, then its variable, then the config file `config.toml` in the folder of the vault, then its default. The setting `listen` has no default: with no value, the server listens only on the socket of the vault.

An XDG variable that is not set or is empty gives the folder under `$HOME`. Without `HOME` too, the command stops with an error.

The default storage is that folder, also when its name has a `#`, a `?`, or a `%`. [[crates/kessl-core/src/settings/machine.rs#Machine#get]] makes the URL from the folder with `Url::from_file_path`, which encodes these characters. A data folder that is not absolute stops the command with an error. A URL drops a `..` with the name before it, as text. So a `..` after a symbolic link gives another folder than the kernel gives.

Every vault has a vault name. A vault name has lowercase letters, digits, `-`, and `_`, from 1 to 64 characters. [[crates/kessl-core/src/settings/machine.rs#Machine#load]] refuses every other name before a program reads or makes a file. The vault name picks the defaults of `--dir` and of `--store`, the socket of the vault, and the pairing that the bridge and the client keep for it. A flag that the user gives wins over the vault name.

### The socket of the vault

One server process serves one vault, on the socket `$XDG_RUNTIME_DIR/kessl/<name>.sock`. Only its user can open that socket.

The function [[crates/kessl-server/src/machine.rs#listen_on_socket]] makes the folder `kessl`, sets its mode to `0700`, and binds the socket. The bridge and the client connect to the same path, so a vault name alone is enough for the three of them. Only the client looks for a vault name upward from the current folder, in a file `.kessl`.

- The server sets the mode of the folder `kessl` at each start. Only the owner of a folder can set its mode, so the start fails for a folder that another user made, and it closes a folder that was open. So no other user connects to the socket.
- The login makes the runtime folder `$XDG_RUNTIME_DIR` for one user and closes it to every other user. So no other user puts a folder or a socket of their own in the place of the one of the server while the server is down. kessl relies on the login for this, and the bridge and the client do not check the folder. See [[0014-a-server-listens-on-a-unix-socket-and-on-tcp-only-when-asked]].
- Without `XDG_RUNTIME_DIR`, or with an empty one, the command stops with an error before it makes a vault. It uses no other folder.
- The file `<name>.lock` beside the socket holds the lock of the socket. The server takes the lock before it binds, and it holds the lock until its process ends. A second server of the same vault name finds the lock taken and stops with an error.
- A server does not remove its socket when it stops. The next server of the vault holds the lock, so it removes the socket file that it finds and binds a new one. A client that connects to the socket of a server that stopped gets no connection.
- With `--listen <address>`, the server listens on that TCP address too, in [[crates/kessl-server/src/machine.rs#listen_on_tcp]], for a client on another machine. TCP has no TLS yet: the pairing code, the client token, the PIN, and every secret cross the network in plain text. Every process that reaches the address can send a request.
- The server answers the same HTTP API on the socket and on the TCP address, with the same client tokens. Only a pairing with no pairing code is for the socket alone.

### The bridge on a machine

The command `kessl bridge` runs the bridge. It takes four settings and the command `kessl bridge pair <url>`, and it finds the server from its settings, then its pairing, then the socket of the vault.

The settings are `vault`, `dir`, `server`, and `bridge-token-file`. Its flags take the place of the global flags of `kessl` with the same names, and it refuses the flags `--json` and `--client-token-file` of the client. When no flag, no variable, and no key of the config file gives `server`, the bridge uses the address of its pairing, else the socket of the vault. A URL in `server` is a TCP address. The bridge prints the address that it uses on the standard error. It takes its client token from the file of `bridge-token-file`, else from its pairing. With neither, it pairs itself over the socket with the access `sign`, and over the network it stops with one line that says to run `kessl bridge pair <url>`. The function [[crates/kessl-fido/src/bridge.rs#device_name]] gives the name of the device: `kessl` for the vault `default`, and `kessl (<name>)` for every other vault, so a browser can tell two security keys apart. The bridge needs read and write access to `/dev/uhid`.

### The paired clients at the command kessl server

The command `kessl server clients` changes the paired clients with no running server and no PIN, because they are plain files in the storage.

A running server takes each change at the next request.

| Command | What it does |
|---------|--------------|
| `kessl server clients` | Prints one line for each client: its id, its name, its access, and `paired` or `waiting`, with a tab between |
| `kessl server clients add <name> --access <full\|sign>` | Prints the pairing URL of a new client on the standard output, and its QR code on a standard error that is a terminal. The address is `--address`, else `http://` and the setting `listen`. With neither, the command stops. |
| `kessl server clients rm <client>` | Removes the client with this id, or the one client with this name. Several clients with the name stop the command, and it lists their ids. |

## The server on Cloudflare Workers

The module `cloudflare` of `kessl-server` is the startup of the server library on Cloudflare Workers. It puts the router behind the fetch handler of `workers-rs`.

The page [[docs/workers.md]] says how someone deploys it, and the page [[webassembly]] says what compiles for that target.

- The fetch handler passes every request to one Durable Object, [[crates/kessl-server/src/cloudflare.rs#VaultServer]], which holds the `Server` in memory. Cloudflare runs one instance of it, so the security key keeps its state between the requests of one login.
- Every request comes over the network, so the Worker gives the router `Via::Network`, and no client pairs itself there.
- The key protection is [[crates/kessl-server/src/cloudflare.rs#WorkerSecret]]: the secret `KESSL_SERVER_KEY` holds the text of the server key as it is, with no PIN. The clock is [[crates/kessl-server/src/cloudflare.rs#WorkerClock]], the clock of JavaScript.
- The route `POST /v1/init` makes the first vault and gives the pairing URL of the first client. It needs the token in the secret `KESSL_INIT_TOKEN`, and no other route takes it.
- The storage is [[crates/kessl-server/src/cloudflare/storage.rs#R2Storage]], an `object_store` on the R2 bucket of the binding `VAULT`. It gives `PutMode::Create` and `PutMode::Update` with the conditions of R2, `etagDoesNotMatch: "*"` and `etagMatches`, so two writers work as on every other storage.
- Cloudflare removes an idle Durable Object from memory, and the next request starts the server again, unlocked. So a lock holds only until then.

## Several servers

Two servers can hold one vault. Each has its own server key, and they share the storage or keep two storages the same with a copy.

### A second server

A second server makes its own server key, and a server that holds the vault gives that key a slot in every file. The two servers share the paired clients.

See [[0010-each-server-has-its-own-server-key]].

```
New server:     kessl server join          → server.key, and the recipient on the standard output
First server:   kessl server add-server <recipient>
                  → open_server_key opens the server key of this server
                    → Vault::add_recipient writes meta.age, then every file again
New server:     kessl server run           → Vault::open with its own server key
```

- The command `kessl server join` makes the files of a new server and no vault, and it reads no storage. The function [[crates/kessl-server/src/server.rs#join]] makes the server key, and seals it with a PIN that the command takes as `init` does. The command prints the recipient of the new server key on the standard output. It stops with an error when the folder already holds `server.key`.
- The command `kessl server add-server <recipient>` runs on a server that holds the vault. It opens the server key of that server as an unlock does: the key protection, and the PIN from the variable `KESSL_PIN`, else from a prompt without echo. Then it calls `Vault::add_recipient`. The server of that vault can run during the command.
- Whoever changes the recipient on its way between the two commands gets a slot in every file. Carry it over a channel that you trust.
- The new server opens the vault only after the command: before it, `kessl server run` stops with the error of `Error::NoSlot`, and `POST /v1/unlock` answers `500` with `unlock_failed`.
- The new server uses the same storage with its own `--store`, such as one `s3://` URL for both servers, or a storage of its own that the copy keeps the same.

### The copy between two storages

The command `kessl server copy <url>` makes the storage of its server and another storage hold the same files. The later file of each entry wins.

The server that runs the command holds the vault in its own storage, such as a folder on the machine of the owner, and the other storage can be a bucket with the S3 API. See [[0016-the-later-file-of-an-entry-wins-a-copy]].

```
kessl server copy s3://bucket
  → open_server_key opens the server key of this server
    → Vault::copy_with (crates/kessl-core/src/vault/layout/copy.rs)
      → the other storage gets meta.age when it holds no vault
      → both storages list the same recipients, or the copy stops
      → each path of an entry or of a delete mark, on either storage: the winning file goes to the other storage
```

- The copy opens each file that differs on the two storages, and seals the winner again for the recipients of the storage that takes it. So each file has a slot for each recipient of its storage, and a file that the server key cannot open stops the copy. A passkey goes whole, which the HTTP API never gives. Two files that hold the same count as the same, so a second copy moves nothing.
- A file that only one storage holds goes to the other one. Of two files at one path, the one with the later time inside wins: `updated` of an entry, `deleted` of a delete mark. A mark wins over an entry of the same time, and the bytes decide two entries of the same time, so both ways decide the same.
- Each write is conditional. When a server writes a path during the copy, the copy reads that path again and decides again.
- Both storages must hold one vault, with the same site key. A storage with another vault gives `Error::OtherVault`, and one with no slot for the server key gives `Error::NoSlot`. The copy changes no file then.
- Both storages must list the same recipients, else the copy stops with `Error::OtherRecipients`, which names the recipients that each one lists alone, and it changes no file. The copy changes no list, because a list that it joined would give a slot back to a server key that `rotate` or `recover` replaced. To give the other storage a new recipient, run `kessl server add-server --store <url> <recipient>` on a server with a slot there.
- The copy runs once and stops. It prints how many files went each way. The owner runs it again, such as from a timer, to keep the two storages the same.
- The copy takes no file of `service-keys/`: a service key belongs to one server.
- A storage with the S3 API takes its settings from the `AWS_*` variables of the process, as `--store` does.

### A new server key

A server gets a new server key in the slot of its old one, in every file. The slots of the recovery key and of the other servers stay.

See [[0015-a-server-gets-a-new-server-key-in-the-slot-of-the-old-one]].

```
kessl server recover [--replace <recipient>]   → KeyPair::from_text reads the recovery key
kessl server rotate                            → open_server_key opens the server key of this server
  → main.rs makes the new server key and prints its recipient
    → kessl_server::replace_server_key with Opener::RecoveryKey or Opener::ServerKey
      → seal_server_key seals the new server key with the new PIN
      → kessl_core::vault::replace_server_key writes meta.age, then every file that the new key does not open
  → main.rs writes server.key in place of the old one
```

- The two commands differ only in the key that opens the vault. The command `recover` takes the recovery key from a standard input that is no terminal, else from a prompt without echo. The command `rotate` opens the server key of this server as `add-server` does. Each one takes the new PIN from the variable `KESSL_NEW_PIN`, else from a prompt without echo that asks twice. With no variable and a standard input that is no terminal, it stops before it changes anything.
- The function [[crates/kessl-core/src/vault/layout.rs#replace_server_key]] takes the key that opens the vault, the recipient of the old server key, and the new server key. The key that opens the vault is the recovery key or the old server key: another server key gives `Error::WrongRecoveryKey`, and a key with no slot gives `Error::NoSlot`. With no recipient, the vault must have one server key, else it gives `Error::WhichServerKey` with the recipients of its server keys. The command `recover` gives the recipient with `--replace`, and `rotate` gives the one of its own server key.
- The vault writes `meta.age` first. From then on, a server that runs writes each file for the new list, and the old server key reads no list. Then the function `write_files_again` writes again every file that the new server key does not open, and it runs again until it writes none. The function `opens` reads only the header of a file. `Vault::add_recipient` uses `write_files_again` too.
- The new server key is sealed before a file changes, so a short PIN or a key protection that fails leaves the vault as it was. A run that stops halfway leaves every file open to the recovery key and to the other servers. The command prints the recipient of the new server key on the standard output before the vault changes, and `recover --replace <that recipient>` finishes the work.
- The command writes `server.key` beside the old one and renames it, with the function [[crates/kessl-cli/src/server_command.rs#replace_private]]. So the folder holds the old file or the new one, and never half a file.
- The paired clients stay, because the storage keeps them. A client on a new machine after a recovery goes on with no new pairing. The owner removes a client whose client token leaked.
- The server of this folder stops working when its old server key loses its slot, so stop it first and start it again after. The other servers go on with no restart.
- The file of a service key holds the server key of the server that made it, so a new server key makes the service keys of this server useless, as [[0013-a-service-key-opens-the-vault-with-no-owner-there]] says. The two commands leave those files as they are, and the owner makes the service keys again.

### A new PIN

The command `kessl server pin` changes the PIN of the vault, and it cannot remove it. No file of the vault changes.

It opens the server key of this server as `add-server` does, takes the new PIN as `rotate` does, and seals the same server key again with [[crates/kessl-server/src/server.rs#seal_server_key]]. A server that runs keeps the sealed server key that it read at its start, so it takes the old PIN until it starts again.

## Key abstractions

Each abstraction below is one type or trait that the rest of the code leans on. Each one says what it is, where it lives, and why it matters.

### The key protection

Two operations, `seal` and `unseal`, on the bytes of the server key: its text, or its text encrypted with the PIN.

- **Where**: The trait [[crates/kessl-server/src/protection.rs#KeyProtection]]. On a Linux machine, the module `machine` gives [[crates/kessl-server/src/machine.rs#SystemdCreds]], and the Worker gives [[crates/kessl-server/src/cloudflare.rs#WorkerSecret]].
- **Why it matters**: On a Linux machine the protection is `systemd-creds --user` with the credential name `kessl-server-key`, which binds the sealed bytes to the TPM, to the installation, and to the user. Another host gives another protection, and the router does not change.

### The clock

One operation, `now`, which gives the time since the Unix epoch, with its parts of a second.

- **Where**: The trait [[crates/kessl-server/src/clock.rs#Clock]]. On a Linux machine, the module `machine` gives [[crates/kessl-server/src/machine.rs#SystemClock]], which reads the system clock, and the Worker gives [[crates/kessl-server/src/cloudflare.rs#WorkerClock]].
- **Why it matters**: The library reads no clock of its own, because the system clock of Rust panics on `wasm32-unknown-unknown`. A handler reads the clock with `Server::now`, in whole seconds, and `SecurityKey::answer` takes the time of each request from its caller. So the times of an entry, a TOTP code, the creation time of a passkey, and the 30 seconds of a `getNextAssertion` all come from the host. The idle lock reads the clock with its parts of a second.

### The prompt

One operation, `ask`, which shows a prompt to the owner with a reason and gives an `Answer`: the PIN, or nothing when the owner canceled or no prompt showed.

- **Where**: The trait [[crates/kessl-server/src/prompt.rs#Prompt]] and its [[crates/kessl-server/src/prompt.rs#Reason]], `Server::ask_user` and [[crates/kessl-server/src/server.rs#Server#vault_for_new_service_key]] in [[crates/kessl-server/src/server.rs]]. On a Linux machine, `kessl server run` gives [[crates/kessl-server/src/pinentry.rs#Pinentry]].
- **Reasons**: The reason is `Reason::Unlock` when a request needs an entry and the server is locked, or `Reason::NewServiceKey` with the name and the access of a new service key. The prompt says the reason to the owner.
- **Why it matters**: `Server::vault` and `Server::unlocked_or_ask` ask the owner when a request needs an entry and the server is locked, so the request goes on after the right PIN. `Server::unlocked` asks nobody. `Server::vault_for_new_service_key` asks the owner for each new service key, also while the server is unlocked, and the PIN opens the server key for that one request with no unlock. The function [[crates/kessl-server/src/server.rs#server_key_from_prompt]] shows the prompt for both reasons. A request holds the mutex `last_refusal` while its prompt shows, so one prompt shows at a time, and the requests that arrive wait for its answer. The owner has three tries for the PIN. When the prompts give no PIN that opens the server key, the requests get `423`, or `403` for a new service key, and the server asks again only after 30 seconds on the clock of the host. A vault with no PIN has no prompt, and a host that gives `None` to `Server::new` has none: then a new service key takes the PIN of the request. The server drops the future of `ask` when the client ends its request, and then the prompt goes away. See [[0011-a-locked-server-asks-its-owner-for-the-pin]] and [[0024-every-new-service-key-needs-the-pin-of-the-owner]].
- **On a Linux machine**: `Pinentry::find` takes the program of the setting `pinentry`: a path, or a name in a folder of `PATH`. With no such program, `kessl server run` gives no prompt and says so in one line at its start. For each prompt it runs the program and talks to it in the Assuan protocol: `SETTITLE`, `SETDESC` with the vault name and the reason, `SETPROMPT`, `SETERROR` after a wrong PIN, and `GETPIN`. The text of a new service key gives the access before the name. The function [[crates/kessl-server/src/pinentry.rs#for_assuan]] shows each control character of the name as U+FFFD and sends each `%` as `%25`, so a name cannot add a line or change how the access reads. An `ERR` answer, such as for a cancel, gives no PIN, and the server prints the reason. The program gets the environment of the server, so it needs the display of the owner there.

### The locked and unlocked state

One `tokio` mutex over `Option<Unlocked>` in `Server`. `None` is the locked state, and `Server::new` gives a locked server.

- **What**: [[crates/kessl-server/src/server.rs#Unlocked]] holds the open `Vault`, the `SecurityKey`, and whether the vault has a PIN.
- **Where**: [[crates/kessl-server/src/server.rs#Server]].
- **Why it matters**: Every entry request and every CTAP request holds this mutex from its start to its answer, so the server runs them one at a time. A lock drops the vault with its server key and the security key together. [[crates/kessl-server/src/server.rs#Server#unlock]] takes the PIN as a value and makes a new security key. An unlock of an unlocked server does nothing: it keeps the vault and the security key as they are, and it does not check the PIN.

### The idle lock

The idle time of the server, and the time of the last use. The server locks itself when the two together are over.

- **What**: The time of the last use is in `Inner.last_use`. [[crates/kessl-server/src/server.rs#Server#locks_at]] adds the two, and [[crates/kessl-server/src/server.rs#Server#lock_if_idle]] locks the server when that time is over. The server keeps the parts of a second, so it never locks before the whole idle time is over.
- **Where**: [[crates/kessl-server/src/server.rs#Server#start_idle_time]] sets the time of the last use. An unlock calls it, and so does each handler in [[crates/kessl-server/src/api.rs]] after a use of an entry. A handler for an entry calls it through [[crates/kessl-server/src/server.rs#Server#used_by]], which leaves the time as it is for a request with a service key.
- **Why it matters**: The library starts no timer. The server looks only when something calls `Server::lock_if_idle`: the middleware [[crates/kessl-server/src/api.rs#lock_if_idle]] before each request, and the timer of the Linux binary. A handler that does not call `Server::start_idle_time` gives a request that does not start the idle time again. A vault with no PIN has no idle lock, because its server would unlock again by itself. The page [[docs/api.md]] lists what counts as a use. See [[0009-an-unlocked-server-locks-itself-after-idle-time]].

### The paired clients

The list of paired clients: one plain JSON file `clients/<id>.json` for each client, in the storage beside the folder `vault/`.

- **What**: [[crates/kessl-server/src/clients.rs#Clients]]. A file holds `{"version": 1, "name", "access"}`, and either `{"code_hash", "expires"}` for a client that did not pair yet, or `{"token_hash", "paired"}`. Each hash is the lowercase hex of the SHA-256 of the text. The name of the file gives the id.
- **Where**: [[crates/kessl-server/src/clients.rs]]. [[crates/kessl-server/src/server.rs#Server#clients]] gives the clients of a server, and the command `kessl server clients` makes its own `Clients` on the storage.
- **Why it matters**: The files are not encrypted and need no server key. So a locked server knows its clients, the command `kessl server clients` changes them with no running server and no PIN, and every server of the vault reads the same list. A client token and a pairing code start with the id of their client, so a request reads one file. Every request reads it again, so a removed client stops at once, also when another process removed it. Whoever can write to the storage can add a client too, as the README says.

### The bearer of a request

What a request sent in its header `Authorization`: the client token of a paired client with its access, or a service key with its access and the vault that it opened.

- **What**: [[crates/kessl-server/src/server.rs#Bearer]].
- **Where**: [[crates/kessl-server/src/server.rs#Server#bearer]] makes it, and the middleware [[crates/kessl-server/src/api.rs#require_token]] gives it to the handler. The function [[crates/kessl-server/src/api.rs#service_key_access]] names the requests that a service key may send.
- **Why it matters**: A handler for an entry asks [[crates/kessl-server/src/server.rs#Server#vault_for]] for its vault. A client token gets the vault of the unlocked state, or `423`. A service key gets the vault that it opened, also while the server is locked. The handler of a new service key gets the vault that the PIN opened. All of them hold the one mutex, so the server still answers one request at a time. Every other handler uses the unlocked state only, so no service key reaches it.

### The security key

The state of the passkey logic between two CTAP requests: the key agreement of `hmac-secret`, and the passkeys that a `getNextAssertion` still has to answer with.

- **What**: [[crates/kessl-fido/src/passkey.rs#SecurityKey]]. It lives in `Unlocked`.
- **Why it matters**: A lock between `getAssertion` and `getNextAssertion`, or between the key agreement and its use, makes the browser start again.

### The session of a CTAP request

The passkeys of one site, held in memory for one CTAP request, because `soft-fido2-ctap` calls its storage without `async`.

- **Where**: [[crates/kessl-server/src/session.rs#answer]], and `Session` in [[crates/kessl-fido/src/passkey.rs]].
- **Why it matters**: The vault is `async`. The server loads the passkeys of the site first, runs the request against memory, then stores what changed, and only then answers. A request that names no site, such as `getInfo`, runs with no passkeys.

### The device of the bridge

The trait `Device`, with `read` and `write` of one 64-byte packet. `UhidDevice` of `soft-fido2-transport` is the one on `/dev/uhid`.

- **Where**: [[crates/kessl-fido/src/bridge.rs#Device]].
- **Why it matters**: The tests run the bridge on a device in memory, so they need no `/dev/uhid`.

## External dependencies

kessl wraps these crates and programs, and it has no cryptography of its own.

| Dependency | What kessl uses it for |
|------------|------------------------|
| `soft-fido2-ctap` 0.21, with `experimental-ml-dsa` | The passkey logic: CTAP, the signatures, `hmac-secret` |
| `soft-fido2-transport` 0.21 | CTAPHID and the virtual device on `/dev/uhid` |
| `age` 0.13 | The encryption of every file, with post-quantum recipients |
| `object_store` 0.14 | The storage: a local folder, or the S3 API |
| `axum` 0.8 | The HTTP server |
| `worker` 0.8, of workers-rs | The fetch handler and the Durable Object of the Worker |
| `ureq` 3 | The calls of the bridge and of the client to the server. The module `client` of `kessl-core` gives it the transport over a Unix socket. |
| `totp-rs` 6, `hkdf` 0.13 | The codes and the derived keys |
| `bip39` 3, `diceware_wordlists` 1, `uuid` 1 | The recipes of the generator |
| `systemd-creds` | The seal of the server key on a Linux machine |
| A `pinentry` program | The prompt for the PIN on a Linux machine |
