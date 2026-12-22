# Development

The root `AGENTS.md` gives the checks and the rules of the repo. This page says what the checks cannot run, how the pages of `docs/` and of this vault are written, and how a change lands and reaches a release.

## Tests

The commands `cargo test` and `cargo test --all-features` pass on a machine with no `/dev/uhid` and no TPM. Each test puts a part of its own in the place of the machine.

Such a part is a storage in memory, a key protection that seals nothing, a clock, a prompt, or a fake server.

The tests of the server take these parts from one test host, [[crates/kessl-server/tests/common/mod.rs#TestHost]], so a change to what a host gives a server changes one file.

Every cargo feature is off by default, so the plain checks cover the build with no AGPL code, and the checks with `--all-features` cover the build of a release. A test file that needs a feature names it in `required-features`, so the plain `cargo test` skips it. See [[0026-only-the-code-on-soft-fido2-is-under-the-agpl]].

The tests of the CLI run the real server through `kessl server`, with a `systemd-creds` of the test, and a pinentry program of the test that answers each prompt. No test runs a terminal, so the questions for a PIN and for the recovery key in a terminal have no test.

A test that runs a server gives it a runtime folder in a temp folder with a short path, because the path of a Unix socket must be shorter than 108 bytes.

### Tests that need a real machine

Four tests have `#[ignore]`, and each one says what it needs. Run one with `cargo test --all-features -- --ignored <name>`.

| Test | What it needs |
| --- | --- |
| The test of the device on `/dev/uhid` in [[crates/kessl-fido/tests/bridge.rs]] | `/dev/uhid`, and access to the hidraw device of the security key |
| The test of `init` and `run` in [[crates/kessl-cli/tests/machine.rs]] | `systemd-creds --user`, with a TPM |
| The S3 test in [[crates/kessl-core/tests/vault/storage.rs]] | A storage with the S3 API: `KESSL_TEST_S3_URL` is its URL, and the `AWS_*` variables are its settings |
| The test in [[crates/kessl-server/tests/worker.rs]] | `wrangler` and `worker-build` on the `PATH` |

## Conventions

These rules keep the code, the documents for users, and this vault in step. A change to behavior, to the architecture, or to a decision updates them in the same commit.

### This vault

The pages of `lat.md/` follow the lat.md format, and `pnpm lat` runs `lat-core check` on them. It fails on a wiki link whose target is gone, on an `@lat:` comment whose section is gone, and on a section that has no short first paragraph.

- A page explains a reason, a boundary, or a limit that the code cannot show. It does not repeat the source, the manifests, or the file tree.
- Each section starts with a paragraph of at most 250 characters.
- A link to a page, a file, or a Rust symbol is a wiki link, such as `[[storage#Two writers]]` or `[[crates/kessl-server/src/server.rs#Server#vault_for]]`. A method in an `impl` with type parameters has no symbol link, so link the type and name the method.
- A comment `// @lat: [[section]]` in the code links to the section that explains that code.
- A decision that is hard to reverse gets an ADR in `lat.md/adr/`, listed in [[adr]].

### Documents for users

The folder `docs/` is the docs site: [[docs/index.md]], the guide in `docs/guide/`, the reference in `docs/reference/`, and the skill in `docs/skills/`. People read it first, and agents read its raw markdown.

- One page covers one task or one thing, and it stays short. A page starts with frontmatter that has a `description`.
- A page names only what a user types or sees: commands, flags, settings, routes, files, and output. It names no function of the code.
- A change to a command, a flag, a setting, a route, or an output line updates the page that names it.
- The glossary at [[docs/reference/glossary.md]] owns the terms. No sentence starts with a code span or a symbol.

### Both

A page has no date and no change log, because the Git history is the log. Many pull requests are open at once, and a line that each one adds makes the others conflict.

## Merging

The branch `master` has a merge queue, and the repo has auto-merge. The author runs `gh pr merge <number> --squash` right after filing a pull request, and the queue lands it when its checks pass.

The queue checks each pull request again on top of `master` and of the pull requests ahead of it, so a pull request needs no rebase before it enters. The jobs `check`, `test`, `wasm`, and `lat` are required checks, and CI runs them for the queue through the trigger `merge_group` of [[.depot/workflows/ci.yml]].

The label "do not merge" holds a pull request. While it is there, the required job `label` of [[.depot/workflows/hold.yml]] fails. Without it, that job is skipped, which GitHub counts as passed. A label on a pull request that is already in the queue comes too late.

## Release

Sampo versions kessl from changesets, and CI makes each release. A release has every crate on crates.io, and a GitHub release with the binary for Linux.

Every crate takes one version from [[Cargo.toml]], and [[.sampo/config.toml]] holds them in one fixed group. A release tags each crate: `v<version>` for `kessl-cli`, and `<crate>-v<version>` for the others. A crate names another crate of the workspace with a `version` and a `path`, because crates.io takes no dependency without a version.

### Add a changeset

A pull request that changes what a user gets adds one Markdown file in `.sampo/changesets/`. A pull request that changes only the docs, the tests, or CI adds none.

```md
---
cargo/kessl-cli: patch
cargo/kessl-core: patch
cargo/kessl-fido: patch
cargo/kessl-server: patch
---

The command `kessl ls` sorts the entries by site.
```

- The changeset names every crate with one level: `patch` for a fix, `minor` for a new feature, and `major` for a change that breaks a user. The notes of a release come from the changelog of `kessl-cli`, which gets only the lines of the changesets that name it.
- The text says what a user gets, in one line of the notes.
- The job `check` fails for a changeset that leaves a published crate out, and for one outside the fixed group. So a pull request that adds a crate adds it to the group and to each changeset that waits.

The command `sampo add` writes the file. Install it with `cargo install --locked sampo@0.28.0`.

### What a push to master does

The workflow [[.depot/workflows/release.yml]] runs on a push to `master` only. Its job `ci` runs the checks on the pushed commit, and nothing publishes until they pass.

1. A push that adds a changeset builds a nightly, such as `0.1.0-nightly.20261220.31`, publishes every crate with that version to crates.io, tags it `v<version>`, and replaces the prerelease "Nightly" with it. Each crate of a nightly needs the exact version of the others.
2. While a changeset waits, the job `release` opens or updates the pull request "chore: release kessl" from the branch `release/master`. It removes the changesets, sets the new version, and writes the changelogs. GitHub signs its commit, because `master` takes only signed commits.
3. A merge of that pull request makes the stable release: the crates on crates.io, the tags, and the GitHub release `kessl v<version>`. Only the user merges it, because a version on crates.io stays there for good.

A release has the archive `kessl-<arch>-unknown-linux-gnu.tar.gz` for `x86_64` and `aarch64`, the `.crate` file of each crate, and `badge.json` for the badges of the README. The tag `v<version>` tells that a stable release is done, so a release that fails before its tag runs again on the next push.

Both jobs that publish read the secret `CARGO_REGISTRY_TOKEN` of Depot CI. Its variant `kessl` applies to this repo and to the branch `master` only, so no pull request reads it. The job `check` runs `cargo publish --workspace --dry-run`, so a crate that crates.io would refuse for its manifest or its files fails before it lands.
