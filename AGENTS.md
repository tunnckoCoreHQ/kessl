# Agents

This repo is part of the tunnckoCoreHQ T3 Code project, the `~/github/tunnckoCoreHQ` folder. Agents launch from that folder, which loads the org skills from the `skills` repo and the root `AGENTS.md`. This repo has no skills folder of its own.

kessl is a post-quantum vault for passkeys and secrets, in the line of `pass` and passless: each entry is one `age` file with post-quantum encryption, in a tree of plain folders and files. People host it themselves, with a server that holds the vault and answers requests, a bridge that shows the computer a security key, and a client for the shell.

## Read first

- The page `lat.md/lat.md` is the index of the knowledge base: how kessl is built, and why. Read it first, then `lat.md/overview.md`, then the page that covers your change. `lat.md/architecture.md` gives the contracts between the parts.
- The glossary `GLOSSARY.md` owns the terms. Use them as written.
- The folder `lat.md/adr/` holds the decisions. Read the ADR before you change what it decided.
- The folder `docs/` holds the documents for users of kessl: the client, the settings, the HTTP API, Nix, the deploy to Workers, the Linux pages, and the skills in `docs/skills`.

## Checks

Run all of these before you report a change as done. CI runs the same commands.

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo test --all-features
pnpm install
pnpm lat
```

The command `pnpm lat` runs `lat-core check` on `lat.md/`. It needs Node and pnpm.

## Rules of this repo

- Wrap existing crates. kessl has no cryptography of its own.
- Every kind of entry is equal. A new kind adds a variant and its use, and it changes no storage code and no other kind.
- `cargo test` passes on a machine with no `/dev/uhid` and no TPM. A test that needs one of them has `#[ignore]` and says what it needs.
- A change to behavior, architecture, a term, or a decision updates `lat.md/`, `docs/`, and `GLOSSARY.md` in the same commit. The section "Conventions" of `lat.md/development.md` gives the format of `lat.md/`.
- The long reason behind code lives in a section of `lat.md/`, and the code links to it with a one-line comment `// @lat: [[page#Section]]`.
- The pages of `lat.md/` and `docs/` carry no date and no change log: the Git history is the log. Many pull requests are open at once, and a line that every pull request adds makes every other one conflict.
- A pull request that changes what a user gets adds a changeset: one file in `.sampo/changesets/` that names every crate. The section "Release" of `lat.md/development.md` gives the format and says how a release happens.
- The branch `master` has a merge queue, and the repo has auto-merge. Run `gh pr merge --squash` right after you file a pull request: it enters the queue by itself when its checks pass, and the queue lands it. Never bypass the queue.
