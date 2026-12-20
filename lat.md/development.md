# Development

This page gives the checks of the repo, says which tests need a real machine, and says how a change gets its changeset and how kessl gets a release.

The root `AGENTS.md` owns the rules of the repo.

## Prerequisites

The Rust tools build and test the crates. Node and pnpm check this vault. A real machine runs the server and the bridge.

- Rustup. The file [[rust-toolchain.toml]] picks the stable toolchain with `clippy` and `rustfmt`.
- Node and pnpm, for `pnpm lat`. The file [[package.json]] pins pnpm and `@lat.md/core`.
- To run the server: `systemd-creds` for the user, with a TPM. For the prompt of a locked server: a pinentry program.
- To run the bridge: read and write access to `/dev/uhid`.
- To add a changeset with `sampo add`: sampo 0.26.0. A changeset is also a file that you can write by hand.

## Checks

Run all of these before you report a change as done. CI runs the same commands from [[.depot/workflows/ci.yml]].

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo test --all-features
pnpm install
pnpm lat
```

Every cargo feature is off by default, so the plain commands check the build with no AGPL code, and the commands with `--all-features` check the build of a release. The job `check` also runs clippy on `kessl-cli` with each of the features `server` and `bridge` alone. See [[0026-only-the-code-on-soft-fido2-is-under-the-agpl]].

The command `pnpm lat` runs `lat-core check` on this vault. It fails on a wiki link whose target is gone, on an `@lat:` comment in the code whose section is gone, and on a section with no short leading paragraph.

CI also runs the job `wasm`, which checks that `kessl-core` and the library of `kessl-server` compile for WebAssembly. On that target, the library of the server holds the Worker, so the job runs clippy on it. It needs `rustup target add wasm32-unknown-unknown`. The page [[webassembly]] says what compiles for that target.

```sh
cargo check -p kessl-core --target wasm32-unknown-unknown
cargo check -p kessl-core --target wasm32-unknown-unknown --features s3
cargo clippy -p kessl-server --lib --target wasm32-unknown-unknown -- -D warnings
cargo clippy -p kessl-server --lib --target wasm32-unknown-unknown --features passkey -- -D warnings
```

## Testing

The commands `cargo test` and `cargo test --all-features` pass on a machine with no `/dev/uhid` and no TPM. Every test is in the `tests/` folder of its crate and uses the public names of the crate.

A test file that needs a cargo feature names it in `required-features` in the manifest of its crate, so the plain `cargo test` skips it.

The tests of `kessl-core` have one folder for each module, `vault`, `settings`, and `client`, and each folder is one test binary with its `main.rs`. A test that runs a server gives it a runtime folder of its own in `XDG_RUNTIME_DIR`. That folder is in a temp folder with a short path, because the path of a Unix socket must be shorter than 108 bytes.

### What each test uses

Each group of tests puts something of its own in the place of the machine: a storage in memory, a key protection, a clock, a prompt, or a fake server.

| Tests | What they use in place of the machine |
|-------|---------------------------------------|
| [[crates/kessl-core/tests/vault]] | The storage `memory:///` and local temp folders. `StopsAfter` in [[crates/kessl-core/tests/vault/common/mod.rs]] is a storage that refuses every write after a number of them, for a run that stops halfway. |
| [[crates/kessl-core/tests/settings]] | An `Environment` of the test in the place of the variables of the process, and local temp folders |
| [[crates/kessl-server/tests/api.rs]], [[crates/kessl-fido/tests/passkey.rs]], [[crates/kessl-server/tests/service_keys.rs]] | A key protection and a clock of the test, and CTAP requests that the test builds as a browser does. The tests of the service keys also use a key protection that never unseals, so their locked server never holds the server key. |
| [[crates/kessl-server/tests/prompt.rs]] | A key protection, a clock, and a prompt of the test, which gives the answers that the test sends it |
| [[crates/kessl-server/tests/clients.rs]] | A key protection and a clock of the test, the storage `memory:///`, `Clients` on the same storage in the place of `kessl server clients`, and a router for each `Via` |
| [[crates/kessl-cli/tests/machine.rs]] | The command `kessl server` of the binary `kessl` with XDG folders in a temp folder, and a `systemd-creds` of the test that seals nothing. The tests reach the server over the socket of its vault, and each test pairs its client there with `kessl_core::client::pair_here`. One test reads `/proc` to see that the server listens on a TCP address only with `--listen`. The tests of the prompt give `--pinentry` a script of the test, which answers `GETPIN` with the lines of a file. |
| [[crates/kessl-cli/tests/chain.rs]] | The command `kessl server` on a temp folder with the same `systemd-creds` of the test, the loop of the bridge on a `Device` in memory, and CTAPHID packets that the test builds as Chromium 159.0.8154.107 sends them. Its tests are the only ones that run the server and the bridge together. |
| [[crates/kessl-server/tests/worker.rs]] | The Worker on the local Workers runtime of `wrangler dev`, with a bucket in a local folder. It needs `wrangler` and `worker-build`, so it has `#[ignore]`. |
| [[crates/kessl-fido/tests/bridge.rs]] | A `Device` in memory and a fake server on `tiny_http`, over TCP, for the loop of the bridge |
| [[crates/kessl-cli/tests/bridge.rs]] | A fake server on `tiny_http`, over TCP. The tests of the flags run `kessl bridge` with no pairing, or with a token file that is not there, so it stops before it makes a device. The tests of `kessl bridge pair` give it a temp config folder. |
| [[crates/kessl-core/tests/client/socket.rs]] | A fake server on `tiny_http` that listens on a Unix socket in a temp folder, a listener that accepts nothing for the timeout, and a listener that sees when a shutdown of the agent closes its connection |
| [[crates/kessl-fido/tests/bridge_proxy.rs]] | A fake server and a listener in the place of an HTTP proxy, against the bridge. The test sets the proxy variables of its own process, so it has a file of its own. |
| [[crates/kessl-cli/tests/cli.rs]] | The binary `kessl` against its command `kessl server` on a temp folder, with a `systemd-creds` of the test that seals nothing, and a pinentry program of the test that types the PIN for each new service key and cancels every other prompt. The first command of each test pairs the client over the socket, and a second config folder stands for another machine that pairs with a pairing URL over TCP. |

The tests that run `kessl server` give the PIN in the variable `KESSL_PIN` or with a pinentry program of the test, and a new PIN in `KESSL_NEW_PIN`, so no test needs a terminal. No test covers the questions for the PIN and for the recovery key in a terminal.

### Tests that need a real machine

Four tests have `#[ignore]`, and each one says what it needs. Run one with `cargo test --all-features -- --ignored <name>`.

| Test | What it needs |
|------|---------------|
| `the_device_on_uhid_is_named_kessl_and_carries_an_answer_of_92_packets` in [[crates/kessl-fido/tests/bridge.rs]] | `/dev/uhid`, and read and write access to the hidraw device of the security key |
| `init_then_run_serve_a_vault_in_a_temp_folder` in [[crates/kessl-cli/tests/machine.rs]] | `systemd-creds` for the user, with a TPM |
| The S3 test in [[crates/kessl-core/tests/vault/storage.rs]] | A storage with the S3 API: `KESSL_TEST_S3_URL` is its URL, and the `AWS_*` variables are its settings |
| The test in [[crates/kessl-server/tests/worker.rs]] | `wrangler` and `worker-build` on the `PATH`. The page [[docs/workers.md]] gives the versions. |

## Conventions

These rules keep the code, the documents for users, and this vault in step.

### This vault

The pages in `lat.md/` follow the lat.md format, and `pnpm lat` enforces it. A change to the behavior, the architecture, or a decision updates this vault in the same commit.

- Each section starts with a paragraph of at most 250 characters.
- A link to another page, to a file, or to a Rust symbol is a wiki link, such as `[[architecture#Storage#Two writers]]` or `[[crates/kessl-server/src/server.rs#Server#unlock]]`. The check fails when the target is gone. A method in an `impl` with type parameters, such as `impl<S> Vault<S>`, has no symbol link: link the type and name the method.
- A comment `// @lat: [[section]]` in the code links back to the section that explains that code. The code keeps a short comment, and the long reason lives in the section.
- Each folder has an index page with its own name that lists its pages: [[lat]] for the vault and [[adr]] for the decisions.
- A page says what the code does now. It has no date and no change log: the Git history is the log.

### Documents for users

The folder `docs/` holds the documents for users of kessl, for a docs site later: [[docs/cli.md]], [[docs/settings.md]], [[docs/api.md]], [[docs/nix.md]], [[docs/workers.md]], the Linux pages [[docs/linux-server.md]], [[docs/linux-bridge.md]], and [[docs/linux-services.md]], and the skills in `docs/skills`. The root link `skills` points to `docs/skills`.

A change to a command, a flag, a setting, a route, or an output line updates them in the same commit. No sentence starts with a code span or a symbol, and the terms come from the root `GLOSSARY.md`.

## Merging

The branch `master` has a merge queue, and the repo has auto-merge. A pull request lands this way:

1. Its author runs `gh pr merge --squash` right after the pull request is filed. That turns on auto-merge.
2. When CI passes on the pull request, it enters the queue by itself.
3. The queue checks it again on top of `master` and of the pull requests ahead of it, then squash-merges it.

A pull request needs no rebase before it enters the queue. The jobs `check` and `test` are the required checks, and CI runs them for the queue through the trigger `merge_group` of [[.depot/workflows/ci.yml]].

## Release

Sampo versions kessl from changesets, and CI makes each release. A release is a GitHub release with the binaries for Linux, and no crate goes to crates.io.

[Sampo](https://github.com/bruits/sampo) reads the file [[.sampo/config.toml]]. A release has the binary `kessl` for Linux x86_64 and Linux arm64, with every cargo feature: it runs the server as `kessl server` and the bridge as `kessl bridge`. Every crate has `publish = false`, so `cargo publish` refuses it.

The crates take one version from `[workspace.package]` in [[Cargo.toml]]. The file `.sampo/config.toml` holds them as one fixed group, so Sampo gives them the same version. A release has one tag, `v<version>`.

### Add a changeset

A changeset is one Markdown file in `.sampo/changesets/`. It names every crate with a level, and it gives one line for the changelog.

A pull request that changes what a user gets adds one. A pull request that changes only the docs, the tests, or CI adds none.

```md
---
cargo/kessl-cli: patch
cargo/kessl-core: patch
cargo/kessl-fido: patch
cargo/kessl-server: patch
---

The command `kessl ls` sorts the entries by site.
```

- The file has any name that ends in `.md`.
- The level is `patch` for a fix, `minor` for a new feature, and `major` for a change that breaks a user. Every crate gets the same level.
- The text says what a user gets. It becomes one line in the notes of the release.
- A changeset names every crate. The notes of a release come from `crates/kessl-cli/CHANGELOG.md`, and a crate gets the line of a changeset only when the changeset names it.

The command `sampo add` asks for the same things and writes the file. Install it with `cargo install --locked sampo@0.26.0`.

The job `check` fails for a changeset that leaves a crate out. It also fails for a crate that is not in the fixed group of `.sampo/config.toml`, and for a crate with no `publish = false`. Sampo refuses a release when a crate that takes the version of the workspace is outside the group. So a pull request that adds a crate also adds it to the fixed group and to each changeset in `.sampo/changesets/`.

### What a push to master does

The workflow [[.depot/workflows/release.yml]] runs on a push to `master` only. A pull request and the merge queue show none of its jobs.

None of its jobs is a required check. Its job `ci` calls `.depot/workflows/ci.yml`, which runs `check`, `test`, `wasm`, and `lat` on the pushed commit. Its other jobs are `plan`, `binaries`, `release`, and `nightly`. The jobs `release` and `nightly` wait for `ci`, so a commit that fails a check publishes nothing.

1. **A nightly.** When the push adds a changeset, the job `nightly` builds the version `<version>-nightly.<date>.<count>`, for example `0.1.0-nightly.20261220.31`. The part `<version>` is the version of the release PR, `<date>` is the UTC date of the commit as `YYYYMMDD`, and `<count>` is the number of commits. The job moves the tag `nightly` to a commit that holds that version and its changelog, and it replaces the GitHub prerelease "Nightly" on that tag. The repo has one such prerelease, and it holds the last nightly.
2. **The release PR.** While a changeset waits in `.sampo/changesets/`, the job `release` opens or updates the pull request "chore: release kessl" from the branch `release/master`. That pull request removes the changesets, sets the new version in `Cargo.toml` and `Cargo.lock`, and writes the `CHANGELOG.md` of each crate. Sampo makes the branch again from `master` on each run, with one commit, and pushes it with force.
3. **The stable release.** A merge of the release PR makes the release. Merge it as every other pull request, with `gh pr merge <number> --squash`. After the merge, the version of the workspace has a section in `crates/kessl-cli/CHANGELOG.md` and no tag, and the job `plan` reads that as a stable release. The job `release` then pushes the tag `v<version>` and creates the GitHub release `kessl v<version>`, marked as the latest, with that section as its notes.

### The assets of a release

The job `binaries` builds the binaries of a nightly and of a stable release, each on a sandbox of its own architecture. It runs only on a push that publishes.

The stable release and the prerelease "Nightly" have the same three assets:

| Asset | What it holds |
|-------|---------------|
| `kessl-x86_64-unknown-linux-gnu.tar.gz` | The binary `kessl` for Linux x86_64, with `LICENSE-AGPL` and `LICENSE-APACHE`. It has every cargo feature and the feature `s3` of the server, so it is under the AGPL 3.0 as a whole. |
| `kessl-aarch64-unknown-linux-gnu.tar.gz` | The same for Linux arm64 |
| `badge.json` | The version, in the JSON format of badgen. The stable and nightly badges of the README read it through `badgen.net/https/`. |

The tag tells that a stable release is done. So a stable release that fails before the job `release` pushes the tag runs again on the next push to `master`. A changeset that lands between the last update of the release PR and its merge stays in `.sampo/changesets/`: the release still happens, and that changeset waits for the next release PR.
