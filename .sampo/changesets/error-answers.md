---
cargo/kessl-cli: patch
cargo/kessl-core: patch
cargo/kessl-fido: patch
cargo/kessl-server: patch
---

The server gives every error as JSON with a code: a body over 2 MiB gets `413` with the new code `too_large`, and a path or a query that it cannot read gets `400` with `bad_request`. The unused code `changed` is gone.
