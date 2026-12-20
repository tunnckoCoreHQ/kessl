# Agents

This repo is part of the tunnckoCoreHQ T3 Code project, the `~/github/tunnckoCoreHQ` folder. Agents launch from that folder, which loads the org skills from the `skills` repo and the root `AGENTS.md`. This repo has no skills folder of its own.

kessl is a post-quantum vault for passkeys and secrets, in the line of `pass` and passless: each entry is one `age` file with post-quantum encryption, in a tree of plain folders and files. People host it themselves, with a server that holds the vault and answers requests, a bridge that shows the computer a security key, and a client for the shell.

## Read first

- The glossary `GLOSSARY.md` owns the terms. Use them as written.
- The page `docs/index.md` lists the pages of the docs. Read `docs/overview.md`, then the page that covers your change. `docs/architecture.md` gives the contracts between the crates, and `docs/api.md` gives the HTTP API.
- The folder `docs/adr/` holds the decisions. Read the ADR before you change what it decided.

## Checks

Run all of these before you report a change as done. CI runs the same commands.

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Rules of this repo

- Wrap existing crates. kessl has no cryptography of its own.
- Every kind of entry is equal. A new kind adds a variant and its use, and it changes no storage code and no other kind.
- `cargo test` passes on a machine with no `/dev/uhid` and no TPM. A test that needs one of them has `#[ignore]` and says what it needs.
- A change to behavior, architecture, a term, or a decision updates `docs/` and `GLOSSARY.md` in the same commit.
- The docs pages carry no date and no change log: the Git history is the log. Many pull requests are open at once, and a line that every pull request adds makes every other one conflict.
- A pull request that changes what a user gets adds a changeset: one file in `.sampo/changesets/` that names every crate. The section "Release" of `docs/development.md` gives the format and says how a release happens.
- The branch `master` has a merge queue, and the repo has auto-merge. Run `gh pr merge --squash` right after you file a pull request: it enters the queue by itself when its checks pass, and the queue lands it. Never bypass the queue.
