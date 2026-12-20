---
updated: 2026-12-20
---

# Hosts

> Last updated: 2026-12-20

A host is what a server runs on. kessl has one host today, a Linux machine. The second host is Cloudflare Workers through `workers-rs`, with the same `axum` router. This page says what the server library needs from its host, what assumes a Linux machine today, which limits of Workers matter for a passkey login, what two servers need to share one vault, and in which order the gaps close. The page [webassembly.md](webassembly.md) says which crates compile for WebAssembly.

The line numbers are those of the commit `208b3e8` on `master`. Each item names its function, so a reader finds it after the lines move. A file name with no folder is in `crates/kessl-server/src/`.

## The three ways to run kessl

1. A server and its vault on Cloudflare Workers, in the account of the owner. A client, such as a mobile app, asks that server.
2. A server and its vault on a Linux machine, with the bridge. This way works today.
3. Both, and the two servers share one vault.

The rule for all three is one `axum` router, in `api.rs`. A host gives only what differs: the storage, the key protection, and the startup. The table shows that the startup is more than a listener.

## What a host gives

| Need | Where the library takes it | The Linux binary today | A Worker |
|------|----------------------------|------------------------|----------|
| The storage | A `Storage` value for `init` and `Server::new`, `server.rs:75` and `:100` | A local folder, or the S3 API with the cargo feature `s3`, in `open_storage`, `main.rs:228` | An R2 bucket through its binding. No code for it exists yet. |
| The key protection | The trait `KeyProtection` with `seal` and `unseal`, `protection.rs:9` | A child process `systemd-creds --user`, bound to the TPM, in `SystemdCreds`, `main.rs:70` and `:266` | A secret of the Worker holds the bytes. Cloudflare keeps a secret encrypted and does not show it again. A Worker has no TPM. |
| The clock | Nowhere. The library reads the system clock itself, in `now`, `api.rs:360`, and in `get_timestamp_ms`, `passkey.rs:218` | The system clock | The clock of JavaScript, which `worker::Date::now()` gives. It is the time of the last I/O. |
| The random bytes | Nowhere. The crates call `getrandom` and `rand`, as in `init`, `server.rs:83`, and in `Entry::new`, `crates/kessl-vault/src/vault.rs:36` | The kernel | The Web Crypto API, through the feature `wasm_js` of `getrandom` in `crates/kessl-vault/Cargo.toml:40` |
| The client token | A text for `Server::new`, `server.rs:104` | The file `client.token` with the mode `0600`, `main.rs:123` and `:135` | A secret of the Worker |
| The sealed server key | Bytes for `Server::new`, `server.rs:103` | The file `server.key` with the mode `0600`, `main.rs:122` and `:134` | A secret of the Worker. The text of a server key has 77 bytes, and with a passphrase its file has 259 bytes. A secret holds 5KB. |
| The settings | Nothing. The library has no settings. | The flags `--vault`, `--dir`, `--store`, and `--listen`, the XDG folders, and `HOME`, in `Settings`, `main.rs:51`, and in `xdg_home`, `main.rs:246` | The bindings and the variables of the Wrangler configuration |
| The HTTP listener | The library gives a `Router`, in `Server::router`, `server.rs:120` | A TCP listener on `127.0.0.1:7377` with no TLS, and `axum::serve`, `main.rs:153` | The fetch handler of `workers-rs` calls the router. Cloudflare gives the HTTPS address. |
| The `async` runtime | The library uses only `tokio::sync::Mutex`, `server.rs:9` | The multi-thread runtime of `tokio`, `main.rs:82` | The event loop of JavaScript. Workers runs no `tokio` runtime. |
| The state between two requests | The memory of the process, in `Inner.unlocked`, `server.rs:64`, and in `SecurityKey`, `passkey.rs:325` | One process that lives until Ctrl-C, `main.rs:157` | One Durable Object for each vault. The memory of a plain Worker does not last. |
| One request at a time | The mutex over the unlocked state, in `Server::unlocked`, `server.rs:172` | One process, so one mutex | A Durable Object, which has one instance. A plain Worker can run in several places at once. |
| The first vault | The function `init` returns the sealed server key, the client token, and the recovery key, `server.rs:75` | The command `kessl-server init` writes two files and prints the recovery key once, `main.rs:100` | Not decided. A Worker has no terminal. |
| The passphrase | The argument of `Server::unlock`, `server.rs:127`, and the body of `POST /v1/unlock` | The variable `KESSL_PASSPHRASE`, the standard input, or a prompt, in `new_passphrase`, `main.rs:176` | Only `POST /v1/unlock`. A passphrase in a secret of the Worker protects nothing more than the secret does. |

## What assumes a Linux machine

### What blocks a build for WebAssembly

The source of the library does not block the build. The manifest does. One package holds the library and the binary, and cargo gives both the same dependencies.

| Where | What | The error |
|-------|------|-----------|
| `crates/kessl-server/Cargo.toml:16` | The default features of `axum`, which turn on `tokio` with `net` | The crate `mio` does not compile, with 48 errors |
| `crates/kessl-server/Cargo.toml:25` | The features `net` and `signal` of `tokio` | The crate `mio` does not compile |
| `crates/kessl-server/Cargo.toml:25` | The feature `rt-multi-thread` of `tokio` | The crate `tokio` stops the build: "Only features sync,macros,io-util,rt,time are supported on wasm." |
| `crates/kessl-server/src/main.rs` | The binary, with `std::os::unix::fs` at `:7`, `std::process` at `:9`, and the listener at `:153` | Cargo builds the binary with the package, unless the command has `--lib` |

The crates `clap` at `Cargo.toml:17`, `rpassword` at `:26`, and `url` at `:27` compile for the target. Only the binary uses them.

With the lines 16 and 25 of the manifest changed, and no change to the source, `cargo check -p kessl-server --lib --target wasm32-unknown-unknown` passes, with and without the feature `s3`. The first item of "The order of the changes" gives the change.

### What builds and fails on Workers

The last sentence of each item says how the fact is known: from the trial on the Workers runtime, from the source, or from the documents. The section "How the facts were checked" gives the setup of the trial.

- **The clock of the API.** The function `now` in `api.rs:360` calls `SystemTime::now()`. On `wasm32-unknown-unknown` that call panics with "time not implemented on this platform". The handlers `add_entry` at `:210`, `replace_entry` at `:249`, `next_code` at `:272`, and `ctap` at `:309` call it. In the trial, `POST /v1/entries` got a `500`, and the routes that need no time answered.
- **The clock of the security key.** The function `get_timestamp_ms` in `passkey.rs:218` calls `SystemTime::now()`. The crate `soft-fido2-ctap` calls it in `start_assertion` and in `get_next_assertion`. This is from the source.
- **The clock inside `soft-fido2-ctap`.** With its feature `std`, which `crates/kessl-server/Cargo.toml:22` leaves on, the crate calls `SystemTime::now()` itself for the creation time of a new passkey, in `commands/make_credential.rs:782` of version 0.21.0. kessl cannot give it a clock. Without the feature `std` the creation time is zero. On Linux the feature also gives `mlock` for the key bytes, in `sec_bytes.rs`, so Linux keeps it. In the trial, `makeCredential` panicked with the feature and worked without it.
- **A panic empties the memory.** After a panic, the runtime logged "Reinitializing Wasm application", and the next request ran on a new copy of the program. In the trial, the server was locked again, and the vault in `memory:///` was a new vault with a new client token. The [README of `workers-rs`](https://github.com/cloudflare/workers-rs#panic-recovery-with---panic-unwind) says that a Worker catches a panic only with `worker-build --panic-unwind`, which needs the nightly toolchain.
- **The unlocked state lives in the memory of one process.** The field `Inner.unlocked` in `server.rs:64` holds the open vault with the server key. The function `Server::unlock` at `:127` fills it, and `Server::lock` at `:148` empties it. Cloudflare gives [no guarantee that two requests reach the same instance](https://developers.cloudflare.com/workers/reference/how-workers-works/#distributed-execution), and it can remove an instance at any time. So an unlock holds for one instance only, for a time that Cloudflare does not promise. This is from the documents of Cloudflare.
- **The security key remembers between two requests.** The type `SecurityKey` in `passkey.rs:325` holds the key agreement of `hmac-secret` and the passkeys that a `getNextAssertion` still answers with. A login with a PRF output needs the key agreement request and the login request on the same instance. This is from the documents of Cloudflare.
- **One mutex does not order two instances.** The mutex in `server.rs:64` makes one process answer one request at a time. Two instances of a Worker both write. The function `Vault::code` reads a `hotp` entry, adds one, and writes it, in `crates/kessl-vault/src/uses.rs:16` to `:37`. The handler `replace_entry` reads and writes in `api.rs:246` to `:250`. The function `Vault::put` in `crates/kessl-vault/src/vault.rs:138` writes with no condition. This is from the source.
- **The passphrase needs more memory than Workers gives.** The functions `KeyPair::to_passphrase_file` and `KeyPair::from_passphrase_file` in `crates/kessl-vault/src/keys.rs:30` and `:40` use the passphrase recipient of `age`, which is scrypt with the block size 8. The crate `age` picks the work factor that takes one second on the machine that encrypts, in `native/scrypt.rs:35` of version 0.13.0. A work factor `n` needs 1024 bytes times 2 to the power `n`. The laptop of the trial picks 19, which is 512MiB. On `wasm32-unknown-unknown` the crate cannot measure, and it takes 18, which is 256MiB. An isolate of Workers has 128MB. The local runtime does not enforce that limit. In the trial, an unlock took 1.6 to 1.8 seconds, and the runtime process held 343MB after one use of the passphrase and 105MB without a passphrase.
- **The key protection has no `async`.** The trait in `protection.rs:9` has plain functions. A Worker reads its secret without `async`, so a secret fits the trait. The Secrets Store of Cloudflare needs [an asynchronous call](https://developers.cloudflare.com/secrets-store/integrations/workers/#3-access-the-secret-on-the-env-object), and so does the Web Crypto API, so they do not fit it. This is from the documents of Cloudflare.
- **A list reads one file for each entry, one after the other.** The function `Vault::read_all` in `crates/kessl-vault/src/vault.rs:175` lists the folder and then reads each file. Each read is one subrequest. A login reads the entries of one site this way, in `load`, `session.rs:36`. The route `GET /v1/entries` with no site reads every entry of the vault. This is from the source.
- **The storage `memory:///` is the memory of the instance.** The function `storage_from_url` in `crates/kessl-vault/src/storage.rs:18` makes it. It works on Workers, and it holds nothing after the instance ends. This is from the trial.
- **The clock of `object_store` depends on another crate.** The crate `object_store` 0.14.3 calls `chrono::Utc::now()` when it stores in memory, in `memory.rs:129`, and when it signs for the S3 API, in `aws/credential.rs:230`. On this target `chrono` reads the clock of JavaScript only with its feature `wasmbind`, and `object_store` does not turn it on. The crate `worker` turns it on. In the trial, with `worker`, the storage in memory worked. For a build without `worker` the source says that the call panics.
- **A value of JavaScript is not `Send`.** The trait `KeyProtection` needs `Send + Sync`, in `protection.rs:9`, and so does `ObjectStore`. A storage or a key protection that holds a binding, such as the R2 bucket, needs the [`Send` helpers of `worker`](https://docs.rs/worker/latest/worker/#send-helpers). This is from the documents of `workers-rs`.

These parts worked on Workers in the trial with no change: the router and its middleware, the JSON, the check of the client token, `tokio::sync::Mutex`, the random bytes, `KeyPair::generate`, `Vault::create`, the generator, `getInfo`, and an unlock with no passphrase.

### The server binary

The file `main.rs` is the startup on a Linux machine, so its use of the machine is right. A Worker needs its own startup for each of these parts.

| Lines | What the binary does on the machine |
|-------|-------------------------------------|
| `:7`, `:104`, `:256` | Makes the folder with the mode `0700` and the files with the mode `0600` |
| `:69` to `:80`, `:266` to `:291` | Starts `systemd-creds --user` as a child process to seal and to unseal |
| `:82` | Starts the multi-thread runtime of `tokio` |
| `:100` to `:129` | Runs `init`: asks for the passphrase, writes `server.key` and `client.token`, and prints the recovery key once |
| `:134`, `:135` | Reads `server.key` and `client.token` |
| `:143` to `:151` | Unlocks at the start for a vault with no passphrase, or with `KESSL_PASSPHRASE` |
| `:153` to `:161` | Listens on a TCP address, writes `server.address`, and stops on Ctrl-C |
| `:167`, `:176` to `:204` | Reads the passphrase from a variable, the standard input, or a terminal |
| `:207`, `:219` to `:254` | Picks the folders from the vault name, the XDG variables, and `HOME` |
| `:243` | Gives the variables of the process to the S3 API |

### The clients

The bridge is for a Linux machine, because it needs `/dev/uhid`. It is a client, so it works with a server on any host. The binaries `kessl-bridge` and `kessl` take any address with `--server`, and `ureq` has TLS in both, so an `https` address works.

Three defaults assume that the server is on the same machine. The address `http://127.0.0.1:7377` is in `crates/kessl-bridge/src/main.rs:15` and in `crates/kessl-cli/src/settings.rs:10`. The file `server.address` is read in `crates/kessl-bridge/src/main.rs:87` and in `crates/kessl-cli/src/settings.rs:48`. The file `client.token` in the folder of the server is read in `crates/kessl-bridge/src/main.rs:81` and in `crates/kessl-cli/src/settings.rs:64`. For a server on Workers, the owner gives the address and the client token to each client.

The bridge waits 10 seconds for the server, in `crates/kessl-bridge/src/main.rs:13`. The client `kessl` waits 30 seconds, in `crates/kessl-cli/src/server.rs:10`.

## The limits of Workers for a passkey login

The limits are from the [limits page of Workers](https://developers.cloudflare.com/workers/platform/limits/) on 2026-12-20. The needs of kessl are from the trial.

| Limit | Workers Free | Workers Paid | What kessl needs |
|-------|--------------|--------------|------------------|
| CPU time for each request | 10ms | 30 seconds by default, 5 minutes at most | The whole request of a login took 3.2 to 4.4ms with an ES256 passkey and 4.2 to 12ms with an ML-DSA-65 passkey. A request that does nothing took 1.9 to 3.0ms. An unlock with a passphrase took 1.6 to 1.8 seconds. |
| Memory for each isolate | 128MB | 128MB | 256MiB or more for an unlock with a passphrase. A login needs no large block. |
| Subrequests for each request | 50, and 1000 to the services of Cloudflare | 10,000 by default | One list, and one read for each entry of the site. One write for a new passkey. The route `GET /v1/entries` reads every entry. |
| Connections that wait at the same time | 6 | 6 | One. The vault reads one file at a time. |
| Size of the request body | 100MB or more, by the plan of the zone | 100MB or more, by the plan of the zone | 56 bytes for a login and 169 bytes to make a passkey. The largest CTAPHID message has 7609 bytes. |
| Size of the response body | No limit | No limit | 3449 bytes for a login with ML-DSA-65, and 5414 bytes for a new passkey |
| Size of the Worker | 64MiB | 64MiB | 2.0MB, and 689kB with gzip |
| Start of the Worker | 1 second | 1 second | Not measured alone. The first request, with `init`, took 21 to 36ms. |
| Time for one request | No limit while the client waits | No limit while the client waits | The bridge waits 10 seconds |

What follows from the table:

- **The CPU time decides between the two plans.** A login fits the Paid plan with a wide margin. On the Free plan a login with ES256 fits. A login with ML-DSA-65 is near the limit, because ML-DSA takes a different time for each signature. Cloudflare lets a Worker [run over the limit now and then](https://developers.cloudflare.com/workers/platform/limits/#cpu-time). The times are from one laptop, not from Cloudflare.
- **A passphrase fits neither plan as it is.** The memory rules it out on both plans, and the CPU time rules it out on the Free plan.
- **The size of a request is no limit,** and neither is the size of the Worker.
- **The subrequests limit the list of all entries, not a login.** With the R2 binding, the Free plan reads about 1000 entries in one request. With the S3 API it reads about 50, because a call to the S3 API is a call to an address on the Internet.
- **The memory of a Durable Object ends after idle time.** Cloudflare removes a Durable Object from memory [after 10 seconds with no request when it can hibernate, and after 70 to 140 seconds when it cannot](https://developers.cloudflare.com/durable-objects/concepts/durable-object-lifecycle/). So a server on Workers that keeps the unlocked state in memory locks itself after that time. A vault with no passphrase unlocks again by itself at the next request. A vault with a passphrase waits for the owner each time.
- **The clock does not move while the code runs.** On Workers the clock gives [the time of the last I/O](https://developers.cloudflare.com/workers/reference/security-model/#step-1-disallow-timers-and-multi-threading). The times of an entry and a TOTP code need seconds, so this is enough. A timer [works only while a request runs](https://developers.cloudflare.com/workers/runtime-apis/web-standards/#timers), and a timer of `tokio` [panics on this target](https://docs.rs/tokio/latest/tokio/#wasm-support). See [ADR-0008](adr/0008-the-server-library-takes-the-time-from-its-host.md).

## How the facts were checked

A trial Worker ran the router of `kessl-server` on the local Workers runtime. The trial is not in the repo. Its parts:

- The crate `worker` 0.8.7 with the features `http` and `axum`, built with `worker-build` 0.8.3, on `workerd` 1.20260518.1 from `wrangler` 4.93.0. The newest release of `workers-rs` is [0.9.0](https://github.com/cloudflare/workers-rs/releases/tag/v0.9.0), and the trial did not use it.
- A fetch handler that calls `Server::router`, the storage `memory:///`, and a key protection that returns its input.
- Three changes to a copy of the repo at the commit `a78ee0f`, which is two commits before the line numbers of this page. Each change came after the failure before it was seen. The first is the manifest change of "The order of the changes". The second is the crate `web-time` in place of `std::time` in `api.rs` and `passkey.rs`. The third is `soft-fido2-ctap` without its feature `std`.
- A release build with `opt-level = "s"` and link-time optimization, on an AMD Ryzen 5 5625U. Each time is the time of the whole HTTP request, as `curl` reports it, over 5 to 12 requests.

With the three changes, the router made an ML-DSA-65 passkey and an ES256 passkey, signed a login with each with the CTAP status zero, and added and listed entries. The local runtime enforces neither the CPU limit nor the memory limit, and its clock moves while the code runs.

## Two servers for one vault

Two designs give the third way to run kessl. In the first, the two servers use one storage, such as one R2 bucket that the Worker reaches through its binding and that the Linux machine reaches through the S3 API. In the second, each server has its own storage, and something copies the files between the two.

### What the storage layout already allows

All paths in this section are in `crates/kessl-vault/src/`.

- **One file for each entry, and no index.** Two writers touch the same file only when they change the same entry. The one shared file is `meta.age`, which `Vault::create` writes once, in `vault.rs:91`.
- **The path of an entry comes from the entry.** The function `entry_path` in `vault.rs:208` makes it from the site key, the site, and the id. Two servers that open the same `meta.age` give every entry the same path. The vault refuses a file at another path, in `vault.rs:197`.
- **A file can have more slots.** Each file is encrypted to the list of recipients in `meta.age`, and that list has no fixed length, in `Meta.recipients`, `vault.rs:65`. So each server can have its own server key.
- **The recovery key opens every file** on both sides, with `age` alone.
- **A passkey has no state that two servers count apart.** The use counter is always zero, and a new passkey is marked as able to be backed up. See [ADR-0004](adr/0004-passkey-use-counters-are-always-zero.md).
- **The ids do not collide.** An id is 16 random bytes, or the credential id of a passkey.
- **Each entry carries its own times.** The fields `created` and `updated` are inside the encrypted file, so a server with a slot can tell which of two copies is newer.
- **Both hosts reach R2.** A write to R2 is [visible to every reader at once](https://developers.cloudflare.com/r2/reference/consistency/). R2 can [write only when the file is absent or has a known ETag](https://developers.cloudflare.com/r2/api/s3/conditional-operations/), through both of its APIs.

### What is missing

- **A slot for a second server.** The function `Vault::create` takes one server key and one recovery key, in `vault.rs:78` to `:83`. No function adds a recipient and writes every file again for it. Without one, the two servers hold the same server key, each behind its own key protection.
- **A server that sees a new recipient.** The function `Vault::open` reads `meta.age` once, in `vault.rs:109`, and the server keeps the list until the next unlock. A server that runs while a recipient is added writes files that the new server key cannot open.
- **A write that knows about another writer.** The function `Vault::put` replaces the file with no condition, in `vault.rs:138`. Two servers that change one entry keep the last write and lose the other, with no error. The counter of a `hotp` entry is the worst case, because the two servers give the same code.
- **A delete that lasts.** The function `Vault::delete` removes the file, in `vault.rs:161`. With two storages, the copy on the other side looks like a new entry, and the next copy brings the entry back.
- **The copy between two storages.** No command copies the files, and no rule says which copy wins. The storage cannot compare the two times of an entry, because they are inside the encrypted file.
- **A route for encrypted files.** The HTTP API returns secrets, not files, and it never returns the credential of a passkey. So a copy through the API cannot move a passkey. A copy must read the two storages.
- **A way from the Worker to the machine.** A Worker cannot read a folder of a Linux machine. With two storages, the machine does the copy, through the S3 API of R2.
- **One server for one login.** The state of the security key is in one server. The requests of one login must all go to that server.

## The order of the changes

Each change is small enough for one pull request. The trial made the first three in a shorter form, and the router then ran a passkey login on the Workers runtime.

1. **Give the library its own dependencies.** In `crates/kessl-server/Cargo.toml`, the main table keeps `axum` with `default-features = false` and the features `json` and `query`, and `tokio` with the feature `sync`. A table for `cfg(not(target_arch = "wasm32"))` adds the features `http1` and `tokio` of `axum`, the features `macros`, `net`, `rt-multi-thread`, and `signal` of `tokio`, and the crates `clap`, `rpassword`, and `url`. The manifest `crates/kessl-vault/Cargo.toml:44` does the same for `object_store`. The job `wasm` of `.depot/workflows/ci.yml` gets `cargo check -p kessl-server --lib --target wasm32-unknown-unknown`. On a copy of the repo at the commit `208b3e8`, this check passed, and `cargo clippy --all-targets -- -D warnings` and `cargo test` passed on Linux.
2. **Take the time from the host.** The function `Server::new` takes a clock, and `now` in `api.rs:360` and `get_timestamp_ms` in `passkey.rs:218` use it. The Linux binary gives the system clock. See [ADR-0008](adr/0008-the-server-library-takes-the-time-from-its-host.md).
3. **Stop `soft-fido2-ctap` from reading the system clock on this target.** The same two tables turn off its feature `std` for `wasm32`, so Linux keeps `mlock`. The other way is a change in `soft-fido2-ctap` that takes the creation time from `get_timestamp_ms`, which the crate already has.
4. **Add the crate for the Worker.** A crate `kessl-worker` has a fetch handler that calls `Server::router`, on the storage `memory:///`. A test in CI runs a passkey login on the local Workers runtime. After this change, CI catches a change that breaks Workers.
5. **Keep the vault in R2.** An `ObjectStore` over the R2 binding of `worker` gives get, put, put only when absent, head, delete, and list. The list needs the cursor, because R2 lists [1000 files at most in one call](https://developers.cloudflare.com/r2/api/workers/workers-api-reference/). The other way is the S3 API of `object_store`. It needs a `CryptoProvider`, as [webassembly.md](webassembly.md) says, and each call counts against the 50 subrequests of the Free plan.
6. **Write the startup of a Worker.** The sealed server key and the client token come from secrets, the key protection of Workers returns the bytes, and the settings come from the bindings. This change also decides how the first vault of a Worker is made and how the owner gets the recovery key once.
7. **Keep the state in a Durable Object.** One Durable Object for each vault holds the `Server`, and the Worker passes every request to it. A Durable Object has [one instance, and every request to it reaches that instance](https://developers.cloudflare.com/durable-objects/reference/in-memory-state/). That gives one request at a time, and a state for the security key between two requests. Durable Objects are on [both plans](https://developers.cloudflare.com/durable-objects/platform/limits/).
8. **Make the passphrase fit, or leave it out.** A work factor of 16 needs 64MiB and about 0.4 seconds, by the 1.6 seconds of the trial for 18. The passphrase recipient of `age` takes it with `set_work_factor`. This change needs a decision first.

The third way to run kessl comes after these, in this order: a slot for a second server, a write with a condition, a delete that lasts, and then the copy.

## Open decisions

None of these blocks the first five changes.

- **Which plan the server on Workers is for.** The Free plan has 10ms of CPU time, which a login with ML-DSA-65 can pass, and it has no room for a passphrase.
- **What a passphrase means on Workers.** The choices are a lower work factor, no passphrase on this host, or a client that sends a key in place of the passphrase.
- **What unlocked means on Workers.** A Durable Object loses its memory after 10 to 140 seconds with no request. The choices are a server that locks itself that often, or an unlocked server key in the storage of the Durable Object until a lock.
- **Who makes the first vault of a Worker.** The choices are the Linux binary with the key protection of Workers and a storage in R2, or a route of the Worker that runs once.
- **One storage or two for the third way.** One storage needs the write with a condition. Two storages also need the delete that lasts and the copy.

## Not known

- **The numbers on Cloudflare.** Nothing was deployed. Nobody measured the CPU time that Cloudflare counts for a login, or what the runtime does when an unlock asks for 256MiB. The limits page says that an isolate over the memory limit ends after its requests.
- **The release 0.9.0 of `workers-rs`.** The trial used 0.8.7. The documents of 0.9.0 show the same features `http` and `axum`.
- **The R2 binding as a storage.** No `ObjectStore` over the binding was written, so the work for the `Send` bounds is not known.
- **A Durable Object in Rust with this router.** The trial ran a plain Worker.
- **The start time of the Worker alone,** apart from the first request.
- **A WebAssembly build without the crate `worker`.** The panic of `object_store` in such a build is from the source, and nothing ran it.

## Changes Log

- 2026-12-20: First version.
