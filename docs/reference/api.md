---
description: "The HTTP API of the server: where it answers, the tokens, every route, and every error code."
---

# HTTP API

Every server has one HTTP API with JSON bodies, under `/v1`. The CLI and the bridge use it, and so can any other client. A server on Linux answers on the socket of its vault, and on a TCP address only with `--listen`. A server on Cloudflare Workers answers at the address of the Worker.

```sh
socket="$XDG_RUNTIME_DIR/kessl/default.sock"
token=$(curl -s --unix-socket "$socket" -d '{"name":"script","access":"full"}' http://localhost/v1/pair | jq -r .token)
curl --unix-socket "$socket" -H "Authorization: Bearer $token" http://localhost/v1/status
```

A request over the socket can name any host in its URL, and the server ignores it.

## Tokens

Every request but `POST /v1/pair` has the header `Authorization: Bearer <token>`. The token is the client token of a paired client, or a service key.

| Token | Good for |
| --- | --- |
| A client of the access `full` | Every request |
| A client of the access `sign` | `POST /v1/ctap` and `GET /v1/status` |
| A service key of the access `read` | `GET /v1/status`, `GET /v1/entries`, `GET /v1/entries/{site}/{id}`, `POST .../code`, `POST .../derive`, and `POST /v1/generate` |
| A service key of the access `write` | The requests of `read`, and `POST /v1/entries`, `PUT /v1/entries/{site}/{id}`, and `DELETE /v1/entries/{site}/{id}` |

Any other request gets `401` with `unauthorized`, such as a request with no token, with the token of a removed client or service key, or with a token that is not good for it. The server reads the client from the storage on each request, so a removed client stops at once.

A request that no route takes gets `401` too, and only a client of the access `full` gets `404` or `405` for it. A path with an empty segment, such as `/v1/entries/example.com/` or `/v1/entries//00ff`, names no route, and no route takes the method `HEAD`.

## Routes

| Request | Body | Answer |
| --- | --- | --- |
| `GET /v1/status` | | `200` with `{"locked": false}`, and `locks_at` for an unlocked server with an idle lock |
| `POST /v1/lock` | | `204` |
| `POST /v1/unlock` | `{"pin"}`, or none for a vault with no PIN | `204` |
| `POST /v1/pair` | `{"code"}`, or `{"name", "access"}` over the socket | `200` with the client and its `token` |
| `GET /v1/clients` | | `200` with every client, sorted by name and then by id |
| `POST /v1/clients` | `{"name", "access"}` | `201` with the client, its pairing `code`, and its `expires` |
| `DELETE /v1/clients/{id}` | | `204` |
| `GET /v1/entries[?site=<site>]` | | `200` with every entry, or the entries of one site, without their secrets |
| `POST /v1/entries` | `{"site", "name", "secret"}` | `201` with the entry without its secret |
| `GET /v1/entries/{site}/{id}` | | `200` with the entry and its secret |
| `PUT /v1/entries/{site}/{id}` | `{"name", "secret"}` | `200` with the entry without its secret |
| `DELETE /v1/entries/{site}/{id}` | | `204` |
| `POST /v1/entries/{site}/{id}/code` | | `200` with `{"code"}` for a `totp` or `hotp` entry |
| `POST /v1/entries/{site}/{id}/derive` | `{"context", "length"}` | `200` with `{"key"}` as hex, for a `seed` entry |
| `POST /v1/generate` | A recipe, such as `{"recipe": "phrase", "words": 6, "separator": "-"}` | `200` with `{"value"}` |
| `GET /v1/service-keys` | | `200` with every service key, without the key |
| `POST /v1/service-keys` | `{"name", "access"}`, and `"pin"` on a server with no prompt | `201` with `{"id", "name", "access", "created", "key"}` |
| `DELETE /v1/service-keys/{id}` | | `204` |
| `POST /v1/ctap` | One CTAP request: the command byte, then the CBOR parameters | `200` with the CTAP response, or `202` with no body when the security key stays silent |

- A time is in seconds since the Unix epoch.
- An entry without its secret is `{"id", "site", "name", "kind", "created", "updated"}`. With its secret, it has `secret` in place of `kind`, and the secret holds the `kind` and its fields, as the page [Kinds](kinds.md) gives them. A passkey gives `{"kind": "passkey"}` and no credential.
- A client is `{"id", "name", "access", "paired", "expires"}`. A paired client has `paired`. A client that did not pair yet has `expires`, the end of its pairing code, ten minutes after the request.
- A pairing with `{"name", "access"}` and no code works only over the socket, which only the account of the server can open.
- A `DELETE` of an entry removes its file from the storage.
- The server shows a service key only in the answer that makes it.
- A server on Cloudflare Workers adds `POST /v1/init`, which makes the vault. The page [Run a server on Cloudflare Workers](../guide/server-workers.md) gives it.

## A locked server

A request for an entry with a client token, a request for the clients, the list and the removal of the service keys, and a CTAP request need an unlocked server. On a locked server, such a request shows the prompt, and with the right PIN the server unlocks and answers it. It gets `423` with `locked` when there is no prompt or no PIN, when the user cancels or gives three wrong PINs, and for 30 seconds after such a refusal.

The routes `status`, `lock`, `unlock`, `pair`, and `generate` answer while the server is locked. A request with a service key gets the same answer from a locked server and an unlocked one, and it shows no prompt.

A new service key needs the PIN, also on an unlocked server, and the PIN unlocks nothing. A server with a prompt asks the user, and a refusal gets `403` with `not_confirmed`. A server with no prompt takes the field `pin` of the body. A vault with no PIN makes the key with no prompt, on an unlocked server.

## The idle lock

The server locks itself when no request used an entry for its idle time. A use is a request under `/v1/entries` that succeeds, and a CTAP request that makes a passkey or signs with one. An unlock of a locked server also starts the idle time. A request with a service key is no use.

## Errors

An error is the JSON `{"error": "<code>", "message": "<text>"}`, also when the server cannot read the path, the query, or the body. A message quotes no value of the body, because a body can hold a secret or the PIN. A body has 2 MiB at most.

| Status | Code | When |
| --- | --- | --- |
| `400` | `bad_request` | The body is not the JSON that the route takes, the path, the query, or the body cannot be read, the body gives a new entry an empty site, or it gives a PIN for a new service key to a server with a prompt |
| `400` | `invalid_id` | The id of the entry is not lowercase hex |
| `400` | `wrong_kind` | The entry has another kind than the route needs |
| `400` | `invalid_secret` | The secret cannot be used, such as a `totp` or `hotp` secret that cannot give a code, or the credential is no passkey of this site and id |
| `400` | `invalid_length` | A derived key has 0 bytes or more than 8160 bytes |
| `400` | `invalid_recipe` | The generator cannot make the recipe |
| `400` | `pin_needed` | The vault has a PIN, and the request gave none |
| `400` | `invalid_name` | The name of a new client is empty, has more than 64 characters, or has a control character, a bidirectional control such as U+202E, or a line or paragraph separator |
| `401` | `unauthorized` | The request has no token that is good for it |
| `403` | `wrong_pin` | The PIN is wrong |
| `403` | `not_confirmed` | The user confirmed no new service key |
| `403` | `wrong_code` | The pairing code is wrong, was used, or ended, or a request over the network pairs with no code |
| `404` | `not_found` | The vault holds no such entry, the storage holds no such service key or client, or the API has no such route |
| `405` | `method_not_allowed` | The route does not take this method |
| `409` | `exists` | The vault already holds an entry with this id |
| `409` | `name_taken` | A service key already has this name |
| `409` | `vault_exists` | On Cloudflare Workers: `POST /v1/init` finds a vault in the bucket already |
| `413` | `too_large` | The body is longer than 2 MiB |
| `423` | `locked` | The server is locked, and no prompt unlocked it |
| `500` | `unlock_failed` | The key protection failed, or the vault did not open |
| `500` | `internal` | Every other error: the storage, the encryption, or a file that is not valid |
| `501` | `no_passkeys` | The server has no passkeys, because it was built without the cargo feature `passkey`, and the request is `POST /v1/ctap` or sends an entry of the kind `passkey` |
| `503` | `not_set_up` | On Cloudflare Workers: a binding or a secret is missing |
