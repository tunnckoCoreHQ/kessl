# Overview

kessl is a post-quantum vault for passkeys and secrets that people host themselves. This page says why the workspace has its four crates, and which rules between them no compiler checks.

## Purpose

A user keeps entries in a vault on a server of their own. The CLI is a client of that server and has no use without one.

The server is remote, such as a Worker on Cloudflare, or local, run by the CLI itself on a Linux machine with its feature `server`. The optional bridge lets a browser use the passkeys.

Each entry is one `age` file, so the recovery key opens the vault with no kessl, as [[0001-one-encrypted-file-for-each-entry-with-slots]] says. kessl wraps existing crates and has no cryptography of its own.

## The crates

Four crates split the code by where it runs and by its license. Every crate is under the Apache License 2.0 but `kessl-fido`, which wraps soft-fido2 and is under the AGPL 3.0.

| Crate | What it is | Why it is a crate of its own |
| --- | --- | --- |
| `kessl-core` | The vault, the settings, and what the clients share | Every program needs it, and its modules `vault`, `settings`, and `api` build for WebAssembly. See [[0023-one-core-crate-holds-the-vault-the-settings-and-the-client]]. |
| `kessl-server` | The server library, the pieces of a Linux machine, and the Worker | One router runs on every host. See [[server#The host gives the machine]] and [[0022-the-worker-is-the-server-crate-built-for-webassembly]]. |
| `kessl-fido` | The passkey logic and the loop of the bridge, on soft-fido2 | It holds all the code under the AGPL 3.0. See [[0026-only-the-code-on-soft-fido2-is-under-the-agpl]]. |
| `kessl-cli` | The CLI, with the commands of a local server and of the bridge | A user installs one binary. See [[0025-the-server-crate-is-a-library-and-kessl-server-runs-it]]. |

Every cargo feature is off by default. A CLI that asks a server on another machine needs none, and only the features `passkey` and `bridge` link `kessl-fido`. So a plain build of each crate links no AGPL code, and the release turns every feature on.

## Rules between the crates

Cargo checks the dependencies between crates, but not between the modules of one crate. These rules keep each part where its host can run it.

- The module `vault` of `kessl-core` has no HTTP, starts no process, and takes the current time from its caller. Only its `use` lines keep `ureq` out of it.
- The module `settings` reads no file and no variable, but in its file `machine.rs`, which builds only for Unix. So a Worker takes the same names from its own variables.
- The module `api` has no HTTP and no route table. It holds the bodies that the server and its clients send, so it builds wherever either side runs. See [[overview#The contract of the HTTP API]].
- The module `client` builds only for Unix. It sends the requests of the CLI and of the bridge, and it knows one route of the HTTP API of its own, `POST /v1/pair`.
- The router and the state of the server open no socket and read no file, clock, variable, or terminal. Only the modules `machine` and `cloudflare` of `kessl-server` do, and each gives those parts to the router as values.
- The passkey logic has no vault, no HTTP, and no `async`, and it takes the time of each request from its caller.
- The CLI talks to a server only through the HTTP API, and the bridge only through `POST /v1/pair` and `POST /v1/ctap`. So any host serves them.

## The contract of the HTTP API

The module `api` of `kessl-core` holds the bodies of the requests, of the answers, and of an error, and the pairing URL. The server, the Worker, the CLI, and the module `client` take them, so a renamed field fails to compile on the other side.

The code is in [[crates/kessl-core/src/api.rs]], and its tests turn each body to the JSON on the wire and back. The tests of the server and of the CLI stay the tests of the contract, because they send and read the JSON itself.

- The module builds for WebAssembly, because the Worker answers `POST /v1/init` and its errors with the same types.
- The route table stays in the server, in [[server#The route table]]. The access of a route is a decision of the server, and no client checks it.
- Each error code gives its HTTP status, so a handler names only the code, and two handlers cannot send one code with two statuses.
- The server reads the path, the query, and the body of a request with extractors of its own, so a request that it cannot read gets an error as JSON too: `bad_request`, or `too_large` for a body over 2 MiB. An extractor of `axum` answers with plain text and no code. The oracle [[crates/kessl-server/tests/error_answers_oracle.rs]] holds the error table.
- A client reads an error body field by field, because a proxy or another server can answer with no such body. A field that is not there, or that is no text, takes the status as its message, or `failed` as its code.
- An answer that a client cannot read is an error that quotes no part of the answer, because an answer can hold a secret.
- The CLI passes on a secret that comes as JSON as it came, so the server stays the one that checks it. The flags of a kind build a `Secret`, so the fields of each kind have one owner. A credential or a seed that is no base64 goes to the server as it came, so the server refuses it as it refuses every other secret.
