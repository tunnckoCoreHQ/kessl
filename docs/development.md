---
updated: 2026-12-20
---

# Development

> Last updated: 2026-12-20

This page gives the checks of the repo and says which tests need a real machine. `AGENTS.md` owns the rules of the repo.

## Prerequisites

- Rustup. The file `rust-toolchain.toml` picks the stable toolchain with `clippy` and `rustfmt`.
- To run the server: `systemd-creds` for the user, with a TPM.
- To run the bridge: read and write access to `/dev/uhid`.

## Checks

Run all of these before you report a change as done. CI runs the same commands from `.depot/workflows/ci.yml`.

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

CI also runs the job `wasm`, which checks that `kessl-vault` and the library of `kessl-server` compile for WebAssembly. It needs `rustup target add wasm32-unknown-unknown`. The page [webassembly.md](webassembly.md) says what compiles for that target.

```sh
cargo check -p kessl-vault --target wasm32-unknown-unknown
cargo check -p kessl-vault --target wasm32-unknown-unknown --features s3
cargo check -p kessl-server --lib --target wasm32-unknown-unknown
```

## Testing

The command `cargo test` passes on a machine with no `/dev/uhid` and no TPM. Every test is in the `tests/` folder of its crate and uses the public names of the crate.

| Tests | What they use in place of the machine |
|-------|---------------------------------------|
| `crates/kessl-vault/tests/` | The storage `memory:///` and local temp folders |
| `crates/kessl-server/tests/api.rs`, `passkey.rs` | A key protection and a clock of the test, a vault in the storage `memory:///`, and CTAP requests that the test builds as a browser does |
| `crates/kessl-server/tests/machine.rs` | The binary `kessl-server` with XDG folders in a temp folder, and a `systemd-creds` of the test that seals nothing |
| `crates/kessl-server/tests/chain.rs` | The binary `kessl-server` on a temp folder with the same `systemd-creds` of the test, the loop of the bridge on a `Device` in memory, and CTAPHID packets that the test builds as Chromium 159.0.8154.107 sends them. Its tests are the only ones that run the server and the bridge together. |
| `crates/kessl-bridge/tests/bridge.rs` | A `Device` in memory and a fake server on `tiny_http`. The tests of the flags run the binary `kessl-bridge` with no bridge token file, so it stops before it makes a device. |
| `crates/kessl-bridge/tests/proxy.rs` | A fake server and a listener in the place of an HTTP proxy. The test sets the proxy variables of its own process, so it has a file of its own. |
| `crates/kessl-cli/tests/cli.rs` | The binary `kessl` against the binary `kessl-server` on a temp folder, with a `systemd-creds` of the test that seals nothing. The server binary is the one beside `kessl` in the target folder: `cargo test` of the workspace builds it, and a test run of this crate alone builds it with `cargo build`. |

The tests that run the binary `kessl-server` give the PIN in the variable `KESSL_PIN`, so no test needs a terminal. No test covers the prompts for the PIN.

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
- 2026-12-20: The tests in `passkey.rs` of the server run on a vault in the storage `memory:///`.
