# Deploy on Cloudflare Workers

This page says how someone runs a server and its vault in his own Cloudflare account. The crate `kessl-server`, built for `wasm32-unknown-unknown`, is the server for this host: its module `cloudflare` puts the router of the server behind the fetch handler of `workers-rs`. Every request comes over the network, so the module gives the router `Via::Network`. Its configuration fits the Free plan and the Paid plan of Workers: the Durable Object class has the SQLite backend, which is the one that the Free plan has.

## What the Worker holds

| Part | Where it is on Cloudflare | Name |
|------|---------------------------|------|
| The server | One Durable Object of the class `VaultServer` | The binding `SERVER` |
| The vault | One R2 bucket | The binding `VAULT`, and the bucket `kessl-vault` |
| The server key | A secret of the Worker | `KESSL_SERVER_KEY` |
| The paired clients | The same R2 bucket, in the folder `clients/` | |
| The token of the route that makes the vault | A secret of the Worker | `KESSL_INIT_TOKEN` |

The file `crates/kessl-server/wrangler.toml` names the Worker `kessl`, the bucket, and the Durable Object. One Worker serves one vault. A second vault needs a second Worker, with another `name` and another `bucket_name` in that file.

## What you need

- A Cloudflare account with R2 turned on.
- Rustup with the target `wasm32-unknown-unknown`: `rustup target add wasm32-unknown-unknown`.
- The tool `worker-build` 0.8.3 on the `PATH`: `cargo install worker-build --version 0.8.3`.
- The tool `wrangler` 4, logged in to the account with `wrangler login`. Run it with `pnpm dlx wrangler` or `bunx wrangler`.

A machine with Nix gets both tools with `nix shell nixpkgs#wrangler nixpkgs#worker-build`.

## Deploy

Run every command in the folder `crates/kessl-server`.

1. Make the bucket.

   ```sh
   wrangler r2 bucket create kessl-vault
   ```

2. Deploy the Worker. The command builds the crate with `worker-build --release -- --features passkey`, so the Worker has the passkey logic, and prints the address of the Worker, such as `https://kessl.<your subdomain>.workers.dev`.

   ```sh
   wrangler deploy
   ```

3. Make the token of the route that makes the vault, and put it in its secret. It is any text that nobody can guess, such as the output of `openssl rand -hex 32`. No other route takes it. The command asks for the text of the secret and deploys the Worker again.

   ```sh
   wrangler secret put KESSL_INIT_TOKEN
   ```

4. Make the first vault. The answer holds the server key, the recovery key, and the pairing URL of the first client, and the Worker gives them only this once. The pairing URL works for ten minutes.

   ```sh
   curl -X POST https://kessl.<your subdomain>.workers.dev/v1/init \
     -H "Authorization: Bearer <the token of the route>"
   ```

   ```json
   {"server_key": "AGE-SECRET-KEY-PQ-1...", "recovery_key": "AGE-SECRET-KEY-PQ-1...", "pairing_url": "https://kessl.<your subdomain>.workers.dev/#..."}
   ```

5. Put the server key in its secret. Keep the recovery key offline: it opens every entry with `age` alone, when no server can. The file `wrangler.toml` sets the code update strategy `immediate`, so the server takes a changed secret at its next request. A `wrangler` that does not know this setting leaves a busy Durable Object on its old secrets for 5 minutes at most.

   ```sh
   wrangler secret put KESSL_SERVER_KEY
   ```

6. Pair the client with the pairing URL, and check the server. An unlocked server answers `unlocked`. The client keeps the address of the Worker and its client token, so it needs no flag after that.

   ```sh
   kessl pair 'https://kessl.<your subdomain>.workers.dev/#...'
   kessl status
   ```

7. Pair the bridge with a pairing URL of the access `sign`. For a phone, the QR code that the command prints on a terminal gives the URL.

   ```sh
   kessl bridge pair "$(kessl clients add bridge --access sign --address https://kessl.<your subdomain>.workers.dev)"
   ```

## Use it

The Worker has the HTTP API of every server, which the page [api.md](api.md) gives. Each client pairs with the Worker once, and then takes the address of the Worker and its client token from its pairing:

- `kessl pair <url>` pairs the client `kessl`, and `kessl clients add <name> --access <full|sign> --address <the address of the Worker>` gives the pairing URL of another client.
- `kessl bridge pair <url>` pairs the bridge.
- The settings `server`, `client-token-file`, and `bridge-token-file` win over the pairing. The page [settings.md](settings.md) gives the settings.

## How the server differs on this host

- **The first vault.** The route `POST /v1/init` makes it, because a Worker has no terminal. The route needs the token in `KESSL_INIT_TOKEN`, because the vault has no client yet. It answers `201` with the two keys and the pairing URL of the first client, with the access `full`, while the bucket holds no vault, and `409` with the code `vault_exists` after that. The Worker has no socket, so no client pairs itself there, and this pairing code is the way in. A Worker cannot set its own secrets, so the owner puts the server key in `KESSL_SERVER_KEY`.
- **No PIN.** The secret `KESSL_SERVER_KEY` is the key protection of this host, and it holds the text of the server key as it is. The server opens its key by itself when it starts, at the first request after Cloudflare removed it from memory. So the client tokens, the secrets of the Worker, and the bucket are what protect the vault here. A Worker gives no prompt, and with no PIN a new service key needs no PIN either, as [ADR-0024](../lat.md/adr/0024-every-new-service-key-needs-the-pin-of-the-owner.md) says.
- **A lock does not last.** Cloudflare removes an idle Durable Object from memory, and the next request starts the server again, unlocked. A `POST /v1/lock` holds only until then.
- **A Worker that is not ready.** Without `KESSL_SERVER_KEY`, the server is locked, and `POST /v1/unlock` gives the reason. Without `KESSL_INIT_TOKEN`, the route that makes the vault answers `503`, and without the bucket, the Worker answers `503` with the code `not_set_up` and the name of what is missing.
- **One request at a time.** Cloudflare runs one instance of the Durable Object, and every request goes to it. So the security key keeps its state between the requests of one login.

## When the answer of step 4 is lost, or its pairing URL ran out

The vault exists, and nobody has its keys or a client of it. It holds no entry yet. Delete its one file, then run step 4 again. A pairing code that ran out pairs nothing, and the next pairing code removes its file.

```sh
wrangler r2 object delete kessl-vault/vault/meta.age --remote
```

## Run it on your machine first

The command `wrangler dev` runs the Worker on the local Workers runtime, with a bucket in a local folder. It reads the two secrets from a file `.dev.vars` in `crates/kessl-server`, with one `NAME=value` on each line.

The test in `crates/kessl-server/tests/worker.rs` does the steps 3 to 7 on that runtime, with requests in the place of the commands of the clients. It makes an ML-DSA-65 passkey, logs in with it, and gets the same PRF output after the Worker starts again. It needs `wrangler` and `worker-build` on the `PATH`, so it has `#[ignore]`:

```sh
cargo test -p kessl-server --features passkey --test worker -- --ignored
```

Nothing in the repo deploys to Cloudflare, and nobody has measured the Worker there. So the CPU time of a login on the Free plan is not known.
