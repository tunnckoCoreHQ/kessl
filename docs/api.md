---
updated: 2026-12-20
---

# API

> Last updated: 2026-12-20

The server has one HTTP API with JSON bodies, under `/v1`. Every client uses it, the bridge uses one route of it, and an agent with a service key uses the routes for entries. The router and every handler are in `crates/kessl-server/src/api.rs`.

## Where the server answers

The server binary answers the API with plain HTTP on the Unix socket of its vault, `$XDG_RUNTIME_DIR/kessl/<vault name>.sock`. Only the user of the server can open that socket. With `--listen <address>`, the server answers on that TCP address too, and TCP has no TLS yet. The routes, the tokens, and the answers are the same on both. See [ADR-0014](adr/0014-a-server-listens-on-a-unix-socket-and-on-tcp-only-when-asked.md).

A request over the socket has a URL with any host, and the server ignores the host:

```sh
curl --unix-socket "$XDG_RUNTIME_DIR/kessl/default.sock" -H "Authorization: Bearer $token" http://localhost/v1/status
```

## Authentication

Every request has the header `Authorization: Bearer <token>`. A server has two tokens, and `kessl_server::init` makes both. The server binary keeps them in the files `client.token` and `bridge.token` of its folder. An agent sends a service key in the same header, in place of a token. The owner makes each service key through this API.

| Token or key | Good for |
|--------------|----------|
| The client token | Every request |
| The bridge token | `POST /v1/ctap` and `GET /v1/status` |
| A service key with the access `read` | `GET /v1/status`, `GET /v1/entries`, `GET /v1/entries/{site}/{id}`, `POST /v1/entries/{site}/{id}/code`, `POST /v1/entries/{site}/{id}/derive`, and `POST /v1/generate` |
| A service key with the access `write` | The requests of `read`, and `POST /v1/entries`, `PUT /v1/entries/{site}/{id}`, and `DELETE /v1/entries/{site}/{id}` |

The middleware `require_token` runs before every route, and before the answer for an unknown route. A request with no token, with a wrong token, or with a token or a service key that is not good for it gets `401` with the code `unauthorized`. The constant `BRIDGE_TOKEN_REQUESTS` names the two requests of the bridge token by method and path. So the bridge token gets `401` also for another method on these two paths, and for an unknown route. The server compares each token in constant time. See [ADR-0008](adr/0008-the-bridge-has-a-token-of-its-own.md).

The function `service_key_access` names the requests of a service key by method and path, with the access that each one needs. So a service key gets `401` for every other request: `POST /v1/lock`, `POST /v1/unlock`, the routes of the service keys, `POST /v1/ctap`, another method on its own paths, and an unknown route. A service key that the owner removed gets `401` for every request, and so does a key pair that is no service key of the vault. The section [Service keys](#service-keys) says how the server answers a request with a service key. See [ADR-0013](adr/0013-a-service-key-opens-the-vault-with-no-owner-there.md).

## Routes

| Request | Handler | Answer |
|---------|---------|--------|
| `GET /v1/status` | `status` | `200` with `{"locked": false}`. An unlocked server with an idle lock adds the time of that lock: `{"locked": false, "locks_at": 1766190600}`. |
| `POST /v1/lock` | `lock` | `204`. The server drops its server key and its security key from memory. |
| `POST /v1/unlock` | `unlock` | Body `{"pin": "..."}`, or no body for a vault with no PIN. `204`. The server loads its server key again. An unlocked server stays as it is. A vault with a PIN gets `400` with `pin_needed` for no PIN, and `403` with `wrong_pin` for a wrong one. A vault with no PIN ignores the PIN. |
| `GET /v1/entries` | `list_entries` | `200` with a list of every entry without its secret. With `?site=<site>`, only the entries of that site. |
| `POST /v1/entries` | `add_entry` | Body `{"site", "name", "secret"}`. `201` with the new entry without its secret. |
| `GET /v1/entries/{site}/{id}` | `get_entry` | `200` with the entry with its secret |
| `PUT /v1/entries/{site}/{id}` | `replace_entry` | Body `{"name", "secret"}`. `200` with the entry without its secret. |
| `DELETE /v1/entries/{site}/{id}` | `delete_entry` | `204` |
| `POST /v1/entries/{site}/{id}/code` | `next_code` | `200` with `{"code": "123456"}` for a `totp` or `hotp` entry |
| `POST /v1/entries/{site}/{id}/derive` | `derive_key` | Body `{"context": "<text>", "length": 32}`. `200` with `{"key": "<hex>"}` for a `seed` entry. |
| `POST /v1/generate` | `generate` | Body: a recipe. `200` with `{"value": "<text>"}` |
| `GET /v1/service-keys` | `list_service_keys` | `200` with a list of every service key, without the key itself |
| `POST /v1/service-keys` | `add_service_key` | Body `{"name", "access"}`. `201` with the new service key and, once, the key itself. |
| `DELETE /v1/service-keys/{id}` | `remove_service_key` | `204` |
| `POST /v1/ctap` | `ctap` | Body: one CTAP request. `200` with the CTAP response, or `202` with no body when the security key stays silent. |

## Route details

### Entries

- An entry without its secret is `{"id", "site", "name", "kind", "created", "updated"}`. An entry with its secret is `{"id", "site", "name", "created", "updated", "secret"}`, and the `secret` has the `kind` and the fields of that kind. The page [architecture.md](architecture.md) lists the kinds. The times are seconds since the Unix epoch.
- `POST /v1/entries` sets the id and the two times. The id is 32 lowercase hex characters. A passkey gets the lowercase hex of its credential id as its id. The `credential` of a passkey must be a `soft-fido2-ctap` credential of the `site` in the body, or the request gets `400` with `invalid_secret`. A passkey that the vault holds already gets `409` with `exists`.
- `GET /v1/entries/{site}/{id}` gives the secret of every kind but one. For a passkey the secret is `{"kind": "passkey"}`, without the `credential`, because the credential holds the private key.
- `PUT /v1/entries/{site}/{id}` replaces the name and the secret and sets `updated`. It keeps the id, the site, and `created`. A passkey in the body must be a credential of this site and this id, or the request gets `400` with `invalid_secret`. An entry that the vault does not hold gets `404`. When another server changes the entry at the same moment, the server reads the entry again and replaces it then.
- `DELETE` puts a delete mark in place of the entry, so a copy from another storage does not bring it back. `DELETE` of an entry that the vault does not hold, or that it deleted, gets `404`.
- An id that is not lowercase hex gets `400` with `invalid_id`.

### Codes and derived keys

- `POST .../code` on a `hotp` entry gives the code of the stored counter, then stores the counter plus one. Two servers on one storage never give the code of one counter: the server that loses the write reads the counter again. On an entry of another kind it gets `400` with `wrong_kind`. A key that is not base32, a code length outside 6 to 8 digits, or a period of zero gets `400` with `invalid_secret`.
- `POST .../derive` gives `length` bytes as lowercase hex. A length above 8160 gets `400` with `invalid_length`. An entry of another kind gets `400` with `wrong_kind`.

### The generator

`POST /v1/generate` stores nothing, and it answers while the server is locked. The body names the recipe in the field `recipe`. One recipe makes 1024 characters or words at most. A recipe that the generator cannot make gets `400` with `invalid_recipe`.

| Recipe | Body | What it makes |
|--------|------|---------------|
| `characters` | `{"recipe": "characters", "length": 20, "sets": ["lowercase", "uppercase", "digits", "symbols"]}` | Random characters from the chosen sets, with one of each set at least. The symbols are `!@#$%^&*`. |
| `pronounceable` | `{"recipe": "pronounceable", "length": 12}` | A word of lowercase letters: a consonant and a vowel in turn |
| `mask` | `{"recipe": "mask", "mask": "?u?l?l-?d?d"}` | A pattern. `?l` is a lowercase letter, `?u` an uppercase letter, `?d` a digit, `?s` a symbol, `?a` any of these, and `??` a question mark. Every other character stands for itself. |
| `phrase` | `{"recipe": "phrase", "words": 6, "separator": "-"}` | Words of the EFF long list |
| `bip39` | `{"recipe": "bip39", "words": 12}` | A BIP39 mnemonic of 12, 15, 18, 21, or 24 English words |
| `uuid` | `{"recipe": "uuid"}` | A random UUID of version 4 |

### Service keys

The owner makes a service key for an agent, so the agent uses the vault with no owner there. The three routes take the client token only, and they need an unlocked server.

- `POST /v1/service-keys` takes a name and an access: `read`, or `write`, which includes `read`. It answers with `{"id", "name", "access", "created", "key"}`. The `key` is the service key: a text that starts with `AGE-SECRET-KEY-PQ-1`. The server shows it in this one answer and keeps it in no file. A name that a service key already has gets `409` with `name_taken`. An access that is not `read` or `write` gets `400` with `bad_request`.
- `GET /v1/service-keys` gives `{"id", "name", "access", "created"}` for each service key, the oldest first. The id is 32 lowercase hex characters.
- `DELETE /v1/service-keys/{id}` removes a service key. After that, every request with the key gets `401`. An id that names no service key gets `404`.

A request with a service key does not use the unlocked state of the server:

- It gets the same answer while the server is locked and while it is unlocked. It never gets `423` and never shows a prompt, so it never needs the owner.
- The function `Server::bearer` in `crates/kessl-server/src/server.rs` opens the vault with the service key, for this one request. The server stays as it is: a locked server stays locked for every other client. The page [architecture.md](architecture.md) gives the file that makes this possible.
- `GET /v1/status` gives the state of the server, so a locked server answers `{"locked": true}` to a service key that it serves.
- A code of a `hotp` entry stores the counter plus one, also for a service key with the access `read`.
- A new server key makes every service key useless: each request with one gets `401`, and `GET /v1/service-keys` leaves it out.

### CTAP

`POST /v1/ctap` takes the CTAP command byte, then the CBOR parameters, and answers with the content type `application/octet-stream`: the status byte, then the CBOR data. A CTAP error is a `200` with a status byte that is not zero. Two requests get `202` with no body: a login that asks for user presence and finds no passkey, and the touch request of Chromium. Then the security key stays silent, and the bridge writes no answer to the browser. The page [architecture.md](architecture.md) gives the contract of the bridge and what a browser sees.

## Locked server

A request for an entry with a token, a request for the service keys, and a CTAP request need an unlocked server. While the server is locked, such a request makes the server ask its owner for the PIN with the prompt of its host. With the right PIN the server unlocks and answers the same request, so the client sees only a slower answer. The request gets `423` with the code `locked` in these cases:

- The host gives no prompt, or the vault has no PIN.
- The owner canceled the prompt, or the prompt did not show.
- The owner gave three wrong PINs.
- The unlock failed for another reason, such as a key protection that fails. Then `POST /v1/unlock` gives the reason.
- One of the last three cases was less than 30 seconds ago. In that time the server shows no prompt.

One prompt shows at a time, and the requests that arrive while it shows wait for its answer. The server drops a request that its client ended, and the prompt of that request goes away. A request that still waits then shows a new prompt. So a client waits as long as a person needs to type the PIN: the bridge and the client `kessl` wait two minutes.

The server asks its owner before it reads the body. The routes `status`, `lock`, `unlock`, and `generate` answer while the server is locked, and they cause no prompt. A request with no token that is good for it causes none too. A request with a service key causes none either: it gets its answer while the server is locked, as the section [Service keys](#service-keys) says. See [ADR-0011](adr/0011-a-locked-server-asks-its-owner-for-the-pin.md).

Every entry request and every CTAP request holds the one mutex of the unlocked state, so the server answers them one at a time. A request with a service key holds it too.

## Idle lock

A server with an idle time locks itself when no request used an entry for that long. The server starts no timer. The middleware `lock_if_idle` runs first for every request, before the check of the token. It calls `Server::lock_if_idle` in `crates/kessl-server/src/server.rs`, which compares the time of the clock of the host with the time of the last use, and locks the server before any route answers. So the first request after the idle time finds a locked server: a request for an entry makes the server ask its owner or gets `423`, as the section "Locked server" says, and the status says `{"locked": true}`. A host can call the same function between two requests, as the Linux binary does with its timer.

The field `locks_at` of the status is the time of the idle lock in whole seconds since the Unix epoch: the time of the last use plus the idle time. The status has no `locks_at` for a locked server, for a server with no idle time, and for a vault with no PIN, which has no idle lock.

Two kinds of request are a use, and each use starts the idle time again:

- A request for an entry that the server answers with success: every route under `/v1/entries`.
- A CTAP request that makes a passkey or signs with one: a `makeCredential`, a `getAssertion`, or a `getNextAssertion` with the CTAP status zero.

An unlock of a locked server also starts the idle time. Every other request leaves the time of the idle lock as it is: a request with a service key, a request for the status, a request to the generator, an unlock of an unlocked server, a request that gets an error, and a CTAP request that uses no passkey, such as `getInfo`, or that gets an error status or no answer.

## Error Handling

An error is the JSON `{"error": "<code>", "message": "<text>"}`. The type `ApiError` makes it. The codes of the vault come from `kessl_vault::Error` in `crates/kessl-vault/src/error.rs`.

The message of `bad_request` quotes no value of the body, because a body can hold a secret or the PIN. The function `read_json` gives the line and the column of a value that the route does not take, and it names a field that is missing.

| Status | Code | When |
|--------|------|------|
| `400` | `bad_request` | The body is not the JSON that the route takes |
| `400` | `invalid_id` | The id of the entry is not lowercase hex |
| `400` | `wrong_kind` | The entry has another kind than the route needs |
| `400` | `invalid_secret` | The secret cannot be used, or the credential is no passkey of this site and id |
| `400` | `invalid_length` | A derived key has more than 8160 bytes |
| `400` | `invalid_recipe` | The generator cannot make the recipe |
| `400` | `pin_needed` | The vault has a PIN, and the unlock gave none |
| `401` | `unauthorized` | The request has no token that is good for it: no token, a wrong token, the bridge token on a request that needs the client token, a service key on a request that its access does not give, or a service key that the vault no longer has |
| `403` | `wrong_pin` | The PIN of the unlock is wrong |
| `404` | `not_found` | The vault holds no such entry, the storage holds no such service key, or the API has no such route |
| `405` | `method_not_allowed` | The route does not take this method |
| `409` | `name_taken` | A service key already has this name |
| `409` | `exists` | The vault already holds an entry with this id |
| `409` | `changed` | Another writer changed the entry during the request |
| `423` | `locked` | The server is locked, and no prompt unlocked it |
| `500` | `unlock_failed` | The key protection failed, or the vault did not open |
| `500` | `internal` | Every other error of the vault: the storage, the encryption, or a file that is not valid |

## Changes Log

- 2026-12-20: First version, from `crates/kessl-server/src/api.rs`. It takes the HTTP API from `architecture.md`.
- 2026-12-20: `POST /v1/unlock` takes the PIN, with the codes `pin_needed` and `wrong_pin`.
- 2026-12-20: `POST /v1/ctap` answers `202` with no body when the security key stays silent.
- 2026-12-20: The message of `bad_request` quotes no value of the body.
- 2026-12-20: A server has two tokens. The bridge token is good for `POST /v1/ctap` and `GET /v1/status` only.
- 2026-12-20: Added the idle lock: every request looks first if the idle time is over, and the status gives `locks_at`.
- 2026-12-20: A locked server asks its owner for the PIN before it answers `423` to a request for an entry.
- 2026-12-20: Added the service keys: the three routes for the owner, what a request with a service key gets while the server is locked, and the code `name_taken`.
- 2026-12-20: Added the codes `exists` and `changed`: the vault writes an entry only when the stored file is still the one that it read.
- 2026-12-20: The server answers on the socket of its vault, and on a TCP address only with `--listen`.
