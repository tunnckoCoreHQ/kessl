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
| `kessl-core` | The vault, the settings, and what the clients share | Every program needs it, and its modules `vault` and `settings` build for WebAssembly. See [[0023-one-core-crate-holds-the-vault-the-settings-and-the-client]]. |
| `kessl-server` | The server library, the pieces of a Linux machine, and the Worker | One router runs on every host. See [[server#The host gives the machine]] and [[0022-the-worker-is-the-server-crate-built-for-webassembly]]. |
| `kessl-fido` | The passkey logic and the loop of the bridge, on soft-fido2 | It holds all the code under the AGPL 3.0. See [[0026-only-the-code-on-soft-fido2-is-under-the-agpl]]. |
| `kessl-cli` | The CLI, with the commands of a local server and of the bridge | A user installs one binary. See [[0025-the-server-crate-is-a-library-and-kessl-server-runs-it]]. |

Every cargo feature is off by default. A CLI that asks a server on another machine needs none, and only the features `passkey` and `bridge` link `kessl-fido`. So a plain build of each crate links no AGPL code, and the release turns every feature on.

## Rules between the crates

Cargo checks the dependencies between crates, but not between the modules of one crate. These rules keep each part where its host can run it.

- The module `vault` of `kessl-core` has no HTTP, starts no process, and takes the current time from its caller. Only its `use` lines keep `ureq` out of it.
- The module `settings` reads no file and no variable, but in its file `machine.rs`, which builds only for Unix. So a Worker takes the same names from its own variables.
- The module `client` builds only for Unix. It sends the requests of the CLI and of the bridge, and it knows one route of the HTTP API of its own, `POST /v1/pair`.
- The router and the state of the server open no socket and read no file, clock, variable, or terminal. Only the modules `machine` and `cloudflare` of `kessl-server` do, and each gives those parts to the router as values.
- The passkey logic has no vault, no HTTP, and no `async`, and it takes the time of each request from its caller.
- The CLI talks to a server only through the HTTP API, and the bridge only through `POST /v1/pair` and `POST /v1/ctap`. So any host serves them.
