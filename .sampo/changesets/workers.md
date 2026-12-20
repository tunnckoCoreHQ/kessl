---
cargo/kessl-bridge: minor
cargo/kessl-client: minor
cargo/kessl-cli: minor
cargo/kessl-server: minor
cargo/kessl-settings: minor
cargo/kessl-vault: minor
cargo/kessl-worker: minor
---

The server runs on Cloudflare Workers: the crate `kessl-worker` keeps the vault in an R2 bucket, and the page `docs/workers.md` says how to deploy it to your own account.
