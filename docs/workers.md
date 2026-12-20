---
updated: 2026-12-20
---

# Deploy on Cloudflare Workers

> Last updated: 2026-12-20

This page says how someone runs a server and its vault in his own Cloudflare account. The crate `kessl-worker` is the server for this host: the router of `kessl-server` behind the fetch handler of `workers-rs`. Every request comes over the network, so the crate gives the router `Via::Network`. Its configuration fits the Free plan and the Paid plan of Workers: the Durable Object class has the SQLite backend, which is the one that the Free plan has.

## What the Worker holds

| Part | Where it is on Cloudflare | Name |
|------|---------------------------|------|
| The server | One Durable Object of the class `VaultServer` | The binding `SERVER` |
| The vault | One R2 bucket | The binding `VAULT`, and the bucket `kessl-vault` |
| The server key | A secret of the Worker | `KESSL_SERVER_KEY` |
| The client token | A secret of the Worker | `KESSL_CLIENT_TOKEN` |
| The bridge token | A secret of the Worker | `KESSL_BRIDGE_TOKEN` |

The file `crates/kessl-worker/wrangler.toml` names the Worker `kessl`, the bucket, and the Durable Object. One Worker serves one vault. A second vault needs a second Worker, with another `name` and another `bucket_name` in that file.

## What you need

- A Cloudflare account with R2 turned on.
- Rustup with the target `wasm32-unknown-unknown`: `rustup target add wasm32-unknown-unknown`.
- The tool `worker-build` 0.8.3 on the `PATH`: `cargo install worker-build --version 0.8.3`.
- The tool `wrangler` 4, logged in to the account with `wrangler login`. Run it with `pnpm dlx wrangler` or `bunx wrangler`.

A machine with Nix gets both tools with `nix shell nixpkgs#wrangler nixpkgs#worker-build`.

## Deploy

Run every command in the folder `crates/kessl-worker`.

1. Make the bucket.

   ```sh
   wrangler r2 bucket create kessl-vault
   ```

2. Deploy the Worker. The command builds the crate with `worker-build --release` and prints the address of the Worker, such as `https://kessl.<your subdomain>.workers.dev`.

   ```sh
   wrangler deploy
   ```

3. Make the two tokens, and put each one in its secret. A token is any text that nobody can guess, such as the output of `openssl rand -hex 32`. Each command asks for the text of the secret and deploys the Worker again.

   ```sh
   wrangler secret put KESSL_CLIENT_TOKEN
   wrangler secret put KESSL_BRIDGE_TOKEN
   ```

4. Make the first vault. The answer holds the server key and the recovery key, and the Worker gives them only this once.

   ```sh
   curl -X POST https://kessl.<your subdomain>.workers.dev/v1/init \
     -H "Authorization: Bearer <the client token>"
   ```

   ```json
   {"server_key": "AGE-SECRET-KEY-PQ-1...", "recovery_key": "AGE-SECRET-KEY-PQ-1..."}
   ```

5. Put the server key in its secret. Keep the recovery key offline: it opens every entry with `age` alone, when no server can. The file `wrangler.toml` sets the code update strategy `immediate`, so the server takes a changed secret at its next request. A `wrangler` that does not know this setting leaves a busy Durable Object on its old secrets for 5 minutes at most.

   ```sh
   wrangler secret put KESSL_SERVER_KEY
   ```

6. Check the server. An unlocked server answers `{"locked": false}`.

   ```sh
   curl https://kessl.<your subdomain>.workers.dev/v1/status \
     -H "Authorization: Bearer <the client token>"
   ```

## Use it

The Worker has the HTTP API of every server, which the page [api.md](api.md) gives. Each client takes the address of the Worker and its token:

- The client `kessl` takes the address from the setting `server`, and the client token from `KESSL_TOKEN` or the file of the setting `client-token-file`.
- The bridge `kessl-bridge` takes the address from the setting `server`, and the bridge token from the file of the setting `bridge-token-file`.
- Each setting comes from its flag, its variable, or the key of the same name in `config.toml`. So a client folder with `server = "https://kessl.example.workers.dev"` in its `config.toml` needs no flag. The page [settings.md](settings.md) gives the settings.

## How the server differs on this host

- **The first vault.** The route `POST /v1/init` makes it, because a Worker has no terminal. The route needs the client token. It answers `201` with the two keys while the bucket holds no vault, and `409` with the code `vault_exists` after that. A Worker cannot set its own secrets, so the owner puts the server key in `KESSL_SERVER_KEY`.
- **No PIN.** The secret `KESSL_SERVER_KEY` is the key protection of this host, and it holds the text of the server key as it is. The server opens its key by itself when it starts, at the first request after Cloudflare removed it from memory. So the client token and the secrets of the Worker are what protect the vault here.
- **A lock does not last.** Cloudflare removes an idle Durable Object from memory, and the next request starts the server again, unlocked. A `POST /v1/lock` holds only until then.
- **A Worker that is not ready.** Without `KESSL_SERVER_KEY`, the server is locked, and `POST /v1/unlock` gives the reason. Without one of the two tokens or without the bucket, the Worker answers `503` with the code `not_set_up` and the name of what is missing.
- **One request at a time.** Cloudflare runs one instance of the Durable Object, and every request goes to it. So the security key keeps its state between the requests of one login.

## When the answer of step 4 is lost

The vault exists, and nobody has its keys. It holds no entry yet. Delete its one file, then run step 4 again.

```sh
wrangler r2 object delete kessl-vault/vault/meta.age --remote
```

## Run it on your machine first

The command `wrangler dev` runs the Worker on the local Workers runtime, with a bucket in a local folder. It reads the three secrets from a file `.dev.vars` in `crates/kessl-worker`, with one `NAME=value` on each line.

The test in `crates/kessl-worker/tests/worker.rs` does the steps 3 to 6 on that runtime. It makes an ML-DSA-65 passkey, logs in with it, and gets the same PRF output after the Worker starts again. It needs `wrangler` and `worker-build` on the `PATH`, so it has `#[ignore]`:

```sh
cargo test -p kessl-worker -- --ignored
```

Nothing in the repo deploys to Cloudflare, and nobody has measured the Worker there. So the CPU time of a login on the Free plan is not known.

## Changes Log

- 2026-12-20: First version.
- 2026-12-20: The clients take the address and the token file from their settings.
- 2026-12-20: The router takes `Via::Network`.
