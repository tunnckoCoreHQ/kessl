---
description: Deploy a server and its vault to your own Cloudflare account.
---

# Run a server on Cloudflare Workers

A server can run in your own Cloudflare account, as a Worker with an R2 bucket. The configuration fits the Free plan and the Paid plan of Workers. You deploy it from a clone of the repo, and the CLI pairs with it over HTTPS.

## What the Worker holds

| Part | Where it is on Cloudflare | Name |
| --- | --- | --- |
| The server | One Durable Object of the class `VaultServer`, with the SQLite backend of the Free plan | The binding `SERVER` |
| The vault and the paired clients | One R2 bucket | The binding `VAULT`, and the bucket `kessl-vault` |
| The server key | A secret of the Worker | `KESSL_SERVER_KEY` |
| The token of the route that makes the vault | A secret of the Worker | `KESSL_INIT_TOKEN` |

The file `crates/kessl-server/wrangler.toml` names the Worker `kessl`, the bucket, and the Durable Object. One Worker serves one vault. A second vault needs a second Worker, with another `name` and another `bucket_name` in that file.

## Passkeys

The Worker keeps no passkeys by default, and it refuses every request of the [bridge](bridge.md). You pick what your Worker supports. To keep passkeys, change the build command in `wrangler.toml` before you deploy:

```toml
[build]
command = "worker-build --release -- --features passkey"
```

The feature `passkey` adds code under the AGPL 3.0, so a Worker with passkeys is under the AGPL 3.0 as a whole. A Worker without them is under the Apache License 2.0.

## What you need

- A Cloudflare account with R2 turned on.
- Rustup with the target `wasm32-unknown-unknown`: `rustup target add wasm32-unknown-unknown`.
- The tool `worker-build` 0.8.3 on the `PATH`: `cargo install worker-build --version 0.8.3`.
- The tool `wrangler` 4, logged in with `wrangler login`. Run it with `pnpm dlx wrangler` or `bunx wrangler`. With Nix, `nix shell nixpkgs#wrangler nixpkgs#worker-build` gives both tools.

## Deploy

Run every command in the folder `crates/kessl-server`.

1. Make the bucket.

   ```sh
   wrangler r2 bucket create kessl-vault
   ```

2. Deploy the Worker. The command builds the crate with the build command of `wrangler.toml` and prints the address of the Worker, such as `https://kessl.<your subdomain>.workers.dev`.

   ```sh
   wrangler deploy
   ```

3. Put a token in the secret `KESSL_INIT_TOKEN`. It is any text that nobody can guess, such as the output of `openssl rand -hex 32`. Only the route that makes the vault takes it.

   ```sh
   wrangler secret put KESSL_INIT_TOKEN
   ```

4. Make the vault. The answer holds the server key, the recovery key, and the pairing URL of the first client. The Worker gives them only this once, and the pairing URL works for ten minutes.

   ```sh
   curl -X POST https://kessl.<your subdomain>.workers.dev/v1/init \
     -H "Authorization: Bearer <the token of step 3>"
   ```

   ```json
   {"server_key": "AGE-SECRET-KEY-PQ-1...", "recovery_key": "AGE-SECRET-KEY-PQ-1...", "pairing_url": "https://kessl.<your subdomain>.workers.dev/#..."}
   ```

5. Put the server key in the secret `KESSL_SERVER_KEY`, and keep the recovery key offline. The server takes the new secret at its next request.

   ```sh
   wrangler secret put KESSL_SERVER_KEY
   ```

6. Pair the CLI with the pairing URL, and check the server. The CLI keeps the address of the Worker and its client token, so it needs no flag after that.

   ```sh
   kessl pair 'https://kessl.<your subdomain>.workers.dev/#...'
   kessl status                             # unlocked
   ```

To pair more clients, such as a phone or the bridge of a Worker with passkeys, see [Pair a client](pairing.md). Use the address of the Worker as `--address`.

## How this server differs

- There is no PIN. The secret `KESSL_SERVER_KEY` holds the server key as it is, and the server opens it by itself. The client tokens, the secrets of the Worker, and the bucket protect the vault. A new service key needs no PIN either.
- A lock does not last. Cloudflare removes an idle Durable Object from memory, and the next request starts the server again, unlocked.
- There is no socket, so no client pairs itself. Each client pairs with a pairing URL.
- Without `KESSL_SERVER_KEY`, the server is locked, and `kessl unlock` gives the reason. Without `KESSL_INIT_TOKEN`, the route that makes the vault answers `503`. Without the bucket, every request gets `503` with the code `not_set_up`.

Nobody has measured the Worker on Cloudflare, so the CPU time of a login on the Free plan is not known.

## When the answer of step 4 is lost

The vault exists, and nobody has its keys or a client of it. It holds no entry yet. Delete its one file, then run step 4 again:

```sh
wrangler r2 object delete kessl-vault/vault/meta.age --remote
```

## Try it on your machine first

The command `wrangler dev` runs the Worker on the local Workers runtime, with a bucket in a local folder. It reads the two secrets from a file `.dev.vars` in `crates/kessl-server`, with one `NAME=value` on each line.
