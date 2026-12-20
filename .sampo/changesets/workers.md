---
cargo/kessl-cli: minor
cargo/kessl-core: minor
cargo/kessl-fido: minor
cargo/kessl-server: minor
---

The server runs on Cloudflare Workers: the crate `kessl-server` builds for it and keeps the vault in an R2 bucket, and the page `docs/workers.md` says how to deploy it to your own account.
