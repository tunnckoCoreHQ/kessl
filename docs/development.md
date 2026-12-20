---
updated: 2026-12-20
---

# Development

> Last updated: 2026-12-20

This page gives the checks of the repo, says which tests need a real machine, and says how a change gets its changeset and how kessl gets a release. `AGENTS.md` owns the rules of the repo.

## Prerequisites

- Rustup. The file `rust-toolchain.toml` picks the stable toolchain with `clippy` and `rustfmt`.
- To run the server: `systemd-creds` for the user, with a TPM. For the prompt of a locked server: a pinentry program.
- To run the bridge: read and write access to `/dev/uhid`.
- To add a changeset with `sampo add`: sampo 0.26.0. A changeset is also a file that you can write by hand.

## Checks

Run all of these before you report a change as done. CI runs the same commands from `.depot/workflows/ci.yml`.

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

CI also runs the job `wasm`, which checks that `kessl-vault`, the library of `kessl-server`, and `kessl-settings` compile for WebAssembly. It needs `rustup target add wasm32-unknown-unknown`. The page [webassembly.md](webassembly.md) says what compiles for that target.

```sh
cargo check -p kessl-vault --target wasm32-unknown-unknown
cargo check -p kessl-vault --target wasm32-unknown-unknown --features s3
cargo check -p kessl-server --lib --target wasm32-unknown-unknown
cargo check -p kessl-settings --target wasm32-unknown-unknown
```

## Testing

The command `cargo test` passes on a machine with no `/dev/uhid` and no TPM. Every test is in the `tests/` folder of its crate and uses the public names of the crate. A test that runs a server gives it a runtime folder of its own in `XDG_RUNTIME_DIR`. That folder is in a temp folder with a short path, because the path of a Unix socket must be shorter than 108 bytes.

| Tests | What they use in place of the machine |
|-------|---------------------------------------|
| `crates/kessl-vault/tests/` | The storage `memory:///` and local temp folders |
| `crates/kessl-settings/tests/` | An `Environment` of the test in the place of the variables of the process, and local temp folders |
| `crates/kessl-server/tests/api.rs`, `passkey.rs`, `service_keys.rs` | A key protection and a clock of the test, and CTAP requests that the test builds as a browser does. The tests of the service keys also use a key protection that never unseals, so their locked server never holds the server key. |
| `crates/kessl-server/tests/prompt.rs` | A key protection, a clock, and a prompt of the test, which gives the answers that the test sends it |
| `crates/kessl-server/tests/machine.rs` | The binary `kessl-server` with XDG folders in a temp folder, and a `systemd-creds` of the test that seals nothing. The tests reach the server over the socket of its vault. One test reads `/proc` to see that the server listens on a TCP address only with `--listen`. The tests of the prompt give `--pinentry` a script of the test, which answers `GETPIN` with the lines of a file. |
| `crates/kessl-server/tests/chain.rs` | The binary `kessl-server` on a temp folder with the same `systemd-creds` of the test, the loop of the bridge on a `Device` in memory, and CTAPHID packets that the test builds as Chromium 159.0.8154.107 sends them. Its tests are the only ones that run the server and the bridge together. |
| `crates/kessl-bridge/tests/bridge.rs` | A `Device` in memory and a fake server on `tiny_http`, over TCP. The tests of the flags run the binary `kessl-bridge` with no bridge token file, so it stops before it makes a device. |
| `crates/kessl-client/tests/socket.rs` | A fake server on `tiny_http` that listens on a Unix socket in a temp folder, a listener that accepts nothing for the timeout, and a listener that sees when a shutdown of the agent closes its connection |
| `crates/kessl-bridge/tests/proxy.rs` | A fake server and a listener in the place of an HTTP proxy. The test sets the proxy variables of its own process, so it has a file of its own. |
| `crates/kessl-cli/tests/cli.rs` | The binary `kessl` against the binary `kessl-server` on a temp folder, with a `systemd-creds` of the test that seals nothing. The server binary is the one beside `kessl` in the target folder: `cargo test` of the workspace builds it, and a test run of this crate alone builds it with `cargo build`. |

The tests that run the binary `kessl-server` give the PIN in the variable `KESSL_PIN` or with a pinentry program of the test, so no test needs a terminal. No test covers the questions for the PIN in a terminal.

Three tests have `#[ignore]`, and each one says what it needs. Run one with `cargo test -- --ignored <name>`.

| Test | What it needs |
|------|---------------|
| `the_device_on_uhid_is_named_kessl_and_carries_an_answer_of_92_packets` in `crates/kessl-bridge/tests/bridge.rs` | `/dev/uhid`, and read and write access to the hidraw device of the security key |
| `init_then_run_serve_a_vault_in_a_temp_folder` in `crates/kessl-server/tests/machine.rs` | `systemd-creds` for the user, with a TPM |
| The S3 test in `crates/kessl-vault/tests/storage.rs` | A storage with the S3 API: `KESSL_TEST_S3_URL` is its URL, and the `AWS_*` variables are its settings |

## Merging

The branch `master` has a merge queue, and the repo has auto-merge. A pull request lands this way:

1. Its author runs `gh pr merge --squash` right after the pull request is filed. That turns on auto-merge.
2. When CI passes on the pull request, it enters the queue by itself.
3. The queue checks it again on top of `master` and of the pull requests ahead of it, then squash-merges it.

A pull request needs no rebase before it enters the queue. The jobs `check` and `test` are the required checks, and CI runs them for the queue through the trigger `merge_group` of `.depot/workflows/ci.yml`.

## Release

[Sampo](https://github.com/bruits/sampo) versions kessl from changesets, and CI makes each release. A release is a GitHub release with the binaries `kessl`, `kessl-server`, and `kessl-bridge` for Linux x86_64 and Linux arm64. No crate goes to crates.io: every crate has `publish = false`, so `cargo publish` refuses it.

The seven crates take one version from `[workspace.package]` in `Cargo.toml`. The file `.sampo/config.toml` holds them as one fixed group, so Sampo gives them the same version. A release has one tag, `v<version>`.

### Add a changeset

A changeset is one Markdown file in `.sampo/changesets/`. It names the crates with a level, and it gives one line for the changelog. A pull request that changes what a user gets adds one. A pull request that changes only the docs, the tests, or CI adds none.

```md
---
cargo/kessl-bridge: patch
cargo/kessl-client: patch
cargo/kessl-cli: patch
cargo/kessl-server: patch
cargo/kessl-settings: patch
cargo/kessl-vault: patch
cargo/kessl-worker: patch
---

The command `kessl ls` sorts the entries by site.
```

- The file has any name that ends in `.md`.
- The level is `patch` for a fix, `minor` for a new feature, and `major` for a change that breaks a user. Every crate gets the same level.
- The text says what a user gets. It becomes one line in the notes of the release.
- A changeset names every crate. The notes of a release come from `crates/kessl-cli/CHANGELOG.md`, and a crate gets the line of a changeset only when the changeset names it.

The command `sampo add` asks for the same things and writes the file. Install it with `cargo install --locked sampo@0.26.0`.

The job `check` fails for a changeset that leaves a crate out. It also fails for a crate that is not in the fixed group of `.sampo/config.toml`, and for a crate with no `publish = false`. Sampo refuses a release when a crate that takes the version of the workspace is outside the group. So a pull request that adds a crate also adds it to the fixed group and to each changeset in `.sampo/changesets/`.

### What a push to `master` does

The workflow `.depot/workflows/release.yml` runs on a push to `master` only. It does not run for a pull request or for the merge queue, so a pull request shows none of its jobs, and none of them is a required check. Its job `ci` calls `.depot/workflows/ci.yml`, which runs `check`, `test`, and `wasm` on the pushed commit. Its other jobs are `plan`, `binaries`, `release`, and `nightly`. The jobs `release` and `nightly` wait for `ci`, so a commit that fails a check publishes nothing.

1. **A nightly.** When the push adds a changeset, the job `nightly` builds the version `<version>-nightly.<date>.<count>`, for example `0.1.0-nightly.20261220.31`. The part `<version>` is the version of the release PR, `<date>` is the UTC date of the commit as `YYYYMMDD`, and `<count>` is the number of commits. The job moves the tag `nightly` to a commit that holds that version and its changelog, and it replaces the GitHub prerelease "Nightly" on that tag. The repo has one such prerelease, and it holds the last nightly.
2. **The release PR.** While a changeset waits in `.sampo/changesets/`, the job `release` opens or updates the pull request "chore: release kessl" from the branch `release/master`. That pull request removes the changesets, sets the new version in `Cargo.toml` and `Cargo.lock`, and writes the `CHANGELOG.md` of each crate. Sampo makes the branch again from `master` on each run, with one commit, and pushes it with force.
3. **The stable release.** A merge of the release PR makes the release. Merge it as every other pull request, with `gh pr merge <number> --squash`. After the merge, the version of the workspace has a section in `crates/kessl-cli/CHANGELOG.md` and no tag, and the job `plan` reads that as a stable release. The job `release` then pushes the tag `v<version>` and creates the GitHub release `kessl v<version>`, marked as the latest, with that section as its notes.

The job `binaries` builds the binaries of a nightly and of a stable release, each on a sandbox of its own architecture. It runs only on a push that publishes. The stable release and the prerelease "Nightly" have the same three assets:

| Asset | What it holds |
|-------|---------------|
| `kessl-x86_64-unknown-linux-gnu.tar.gz` | The three binaries for Linux x86_64, and the `LICENSE`. The server has the cargo feature `s3`. |
| `kessl-aarch64-unknown-linux-gnu.tar.gz` | The same for Linux arm64 |
| `badge.json` | The version, in the JSON format of badgen. The stable and nightly badges of the README read it through `badgen.net/https/`. |

The tag tells that a stable release is done. So a stable release that fails before the job `release` pushes the tag runs again on the next push to `master`. A changeset that lands between the last update of the release PR and its merge stays in `.sampo/changesets/`: the release still happens, and that changeset waits for the next release PR.

## Changes Log

- 2026-12-20: First version.
- 2026-12-20: Added the tests of the vault name, which run the two binaries.
- 2026-12-20: Added the tests of the client, which run `kessl` and `kessl-server`.
- 2026-12-20: Added the test of the whole chain: the binary of the server and the loop of the bridge together.
- 2026-12-20: Added the check of `kessl-vault` for WebAssembly.
- 2026-12-20: The chain has a second test: a login for a site with no passkey.
- 2026-12-20: Added the test of the bridge with an HTTP proxy in the environment.
- 2026-12-20: Added the merge queue of `master`.
- 2026-12-20: The tests of the server and of the whole chain use the bridge token.
- 2026-12-20: The repo has auto-merge, so a pull request enters the queue by itself.
- 2026-12-20: Added the check of the library of `kessl-server` for WebAssembly, and the clock of the tests.
- 2026-12-20: The tests that run `kessl-server` give the PIN in the variable `KESSL_PIN`. Added the tests of a `run` with no vault.
- 2026-12-20: Added the tests of the idle lock. The tests in `api.rs` move a clock of their own, and the test of the timer in `machine.rs` waits for real seconds.
- 2026-12-20: Added the releases: the changesets, the release PR, the nightly, and the stable release.
- 2026-12-20: Added the tests of the prompt. Every test that runs the binary `kessl-server` has a `pinentry` of the test first on its path, which shows no prompt, so no test shows a prompt of this machine.
- 2026-12-20: Added the tests of `kessl-settings`, and its check for WebAssembly.
- 2026-12-20: Added the tests of the service keys.
- 2026-12-20: The release jobs moved to their own workflow, `.depot/workflows/release.yml`, which runs on a push to `master` only and calls `ci.yml` first.
- 2026-12-20: The tests reach the server over the socket of its vault, and the crate `kessl-client` has the tests of the transport over a Unix socket.
