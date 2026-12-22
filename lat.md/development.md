# Development

The root `AGENTS.md` gives the checks and the rules of the repo. This page says what the checks cannot run, how the pages of `docs/` and of this vault are written, and how a change lands and reaches a release.

## Tests

The commands `cargo test` and `cargo test --all-features` pass on a machine with no `/dev/uhid` and no TPM. Each test puts a part of its own in the place of the machine.

Such a part is a storage in memory, a key protection that seals nothing, a clock, a prompt, or a fake server.

The tests of the server take these parts from one test host, [[crates/kessl-server/tests/common/mod.rs#TestHost]], so a change to what a host gives a server changes one file.

Every cargo feature is off by default, so the plain checks cover the build with no AGPL code, and the checks with `--all-features` cover the build of a release. A test file that needs a feature names it in `required-features`, so the plain `cargo test` skips it. See [[0026-only-the-code-on-soft-fido2-is-under-the-agpl]].

The tests of the CLI run the real server through `kessl server`, with a `systemd-creds` of the test, and a pinentry program of the test that answers each prompt. No test runs a terminal, so the questions for a PIN and for the recovery key in a terminal have no test.

A test that runs a server gives it a runtime folder in a temp folder with a short path, because the path of a Unix socket must be shorter than 108 bytes.

The profile `test` in [[Cargo.toml]] optimizes the dependencies, because the tests spend their time in cryptography. The crates of the workspace stay a debug build. A test that depends on the speed of `scrypt` then sees the speed of a release.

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

The folder `docs/` is the content of the docs site, which `site/` builds: [[docs/index.md]], the guide in `docs/guide/`, the reference in `docs/reference/`, and the skill in `docs/skills/`. People read it first, and agents read its raw markdown.

- One page covers one task or one thing, and it stays short. A page starts with frontmatter that has a `description`.
- A page names only what a user types or sees: commands, flags, settings, routes, files, and output. It names no function of the code.
- A change to a command, a flag, a setting, a route, or an output line updates the page that names it.
- The glossary at [[docs/reference/glossary.md]] owns the terms. No sentence starts with a code span or a symbol.

### Both

A page has no date and no change log, because the Git history is the log. Many pull requests are open at once, and a line that each one adds makes the others conflict.

## Merging

The branch `master` has a merge queue, and the repo has auto-merge. The author runs `gh pr merge <number> --squash` right after filing a pull request, and the queue lands it when its checks pass.

The queue checks each pull request again on top of `master` and of the pull requests ahead of it, so a pull request needs no rebase before it enters. The jobs `check`, `test`, and `wasm` are required checks, and CI runs them for the queue through the trigger `merge_group` of [[.depot/workflows/ci.yml]]. No check runs again on `master`: the queue tested the same commit. Depot CI names each check `<workflow> / <job>`, such as `ci / check`, so a new name of a workflow or a job changes the names in the branch rules too.

The commit on `master` is the commit of the queue, so it lists the jobs of the queue next to the jobs of [[.depot/workflows/release.yml]].

The label "do not merge" holds a pull request. While it is there, the required job `label` of [[.depot/workflows/hold.yml]] fails. Without it, that job is skipped, which GitHub counts as passed. A label on a pull request that is already in the queue comes too late.

### The release PR runs no checks

The job `scope` of [[.depot/workflows/ci.yml]] finds the release PR, on the PR and in the queue. The other jobs then skip, and GitHub counts a skipped required job as passed.

The release PR is the one that the bot `depot-code-access[bot]` opened from the branch `release/master` of this repo. The job asks GitHub for the author, because the event of the queue has only the number of the PR. A PR of anybody else with the same title or branch name runs every job. The jobs also run when `scope` fails.

### The preview of the site

A pull request that changes what the site shows gets the preview `pr-<number>.kessl.wgw.lol` from [[.depot/workflows/preview.yml]]. One job deploys it, updates it on each push, and deletes it when the pull request closes.

- What the site shows comes from `docs`, `site`, the script [[.depot/version.sh]], and the action `build-site`. Any other pull request does not list the job, and neither does a release PR. A job of `ci` would show there as skipped, so the preview is a workflow of its own. It is not required.
- `needs` cannot name a job of another workflow. So the first step waits until each check in its list passed, and it fails when one did not. A new job of [[.depot/workflows/ci.yml]] joins that list.
- The delete checks out the default branch, because the branch of a closed pull request can be gone. A pull request that closes before its checks passed has no preview, and the job passes.

### The cache of the checks

A PR and the queue read only the caches of their own branch and of `master`, and `master` runs no check.

So the speed does not come from a cache of `master`. sccache keeps every compiled crate in Depot Cache for all branches, and the cargo tools are downloaded as binaries. The action [[.depot/actions/setup/action.yml]] pins sccache, because v0.22.0 cannot read from Depot Cache. A new version is good when the job log shows cache hits.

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

The workflow [[.depot/workflows/release.yml]] ships either a nightly or a release. Its jobs are `plan`, `build`, `site`, and `publish`, and each waits for the one before it. So a commit that does not build ships nothing.

The script [[.depot/plan.sh]] picks the channel. The push is `prod` when it sets the version of the workspace to one that has a changelog, which only the merge of the release PR does. Else it is `nightly`. A trigger cannot tell the two apart, and a skipped job shows on the commit. So both channels run the same jobs, named `nightly publish` or `prod publish`, and the steps differ.

1. A nightly deploys the site to `nightly.kessl.wgw.lol`. A push that adds a changeset also publishes every crate on crates.io with a version such as `0.1.0-nightly.20261220.31`, the tag `v<version>`, and the prerelease "Nightly", which it replaces. Each crate of a nightly needs the exact version of the others.
2. While a changeset waits, the job `publish` then opens or updates the pull request "chore: release kessl" from the branch `release/master`. It removes the changesets, sets the new version, and writes the changelogs. GitHub signs its commit, because `master` takes only signed commits. The job approves that commit as `olstenlarck`.
3. A merge of that pull request makes the release: the site at `kessl.wgw.lol`, the crates on crates.io, the tags, and the GitHub release `kessl v<version>`. The user starts it with "Merge when ready". No job does, because a version on crates.io stays there for good.

When a job of a release fails, retry it with `depot ci retry`. The next push does not finish the release, because it is a nightly.

A release has the archive `kessl-<arch>-unknown-linux-gnu.tar.gz` for `x86_64` and `aarch64`, the `.crate` file of each crate, and `badge.json` for the badges of the README.

### The site

The folder `site/` builds the landing page and the docs with Blume into the Worker `kessl-site`. The domain `kessl.wgw.lol` changes only with a release, and a merge to `master` goes to `nightly.kessl.wgw.lol`, a preview that nothing deletes.

The jobs that deploy read `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` from the secrets of Depot CI for this repo. Depot gives the token to `master` and to the workflow `preview.yml` only. In a job, only the step that deploys or deletes has it in its `env`. A pull request from a fork gets no secret, so its job builds the site and deploys nothing.

The action [[.depot/actions/build-site/action.yml]] runs `pnpm build`, adds `/version.json`, and runs `cf build`. With `--prebuilt`, the step that deploys uploads that output and builds nothing. The variable `CLOUDFLARE_PREVIEW_BUILD` is `true` for a preview and for nightly, because `cf previews deploy` refuses a production build.

A preview uses the domains that are on the Worker, and only `cf deploy` changes them. The Worker holds `kessl.wgw.lol` for previews alone until the first release runs `cf deploy` with [[site/cloudflare.config.ts]], which turns production on.

### version.json

Every deploy serves the static file `/version.json`, which names the commit that it shows. The script [[.depot/version.sh]] writes it into `dist` after `pnpm build`, with the header `Cache-Control: no-store`.

| Field | Value |
| --- | --- |
| `commit` | The full SHA. In a preview it is the head of the pull request, not the merge commit that CI checks out. |
| `source` | The tree of that commit on GitHub. |
| `channel` | `preview`, `nightly`, or `prod`. |
| `version` | The version that the push publishes. It is `null` in a preview, and on a nightly that publishes none. |
| `pr` | The number of the pull request in a preview, else `null`. |
| `built_at` | The time of the build, in UTC. |

After each deploy, the job reads the file from the public address for up to a minute. It fails when the file does not name the commit that it deployed. A local `pnpm build` writes no such file.

### The secrets of a release

The job `publish` reads two secrets of Depot CI: `CARGO_REGISTRY_TOKEN` for crates.io, and `OLSTENLARCK_HQ_PAT` for the approval.

Both apply to the branch `master` only, so no pull request reads them. The job `check` runs `cargo publish --workspace --dry-run`, so a crate that crates.io would refuse for its manifest or its files fails before it lands.
