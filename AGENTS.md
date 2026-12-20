# Agents

This repo is part of the tunnckoCoreHQ T3 Code project, the `~/github/tunnckoCoreHQ` folder. Agents launch from that folder, which loads the org skills from the `skills` repo and the root `AGENTS.md`. The folder `skills` of this repo is a link to `docs/skills`, the skill of the product for agents that use kessl.

kessl is a post-quantum vault for passkeys and secrets that people host themselves. Each entry is one `age` file with post-quantum encryption, in a tree of plain folders and files. The CLI is a client of a server that holds the vault, and it has no use without one. The server is remote, such as a Worker on Cloudflare, or local, run by the CLI itself on a Linux machine with its cargo feature `server`. The optional bridge shows the computer a security key.

## Read first

- The page `lat.md/lat.md` lists the pages of the knowledge base. Read `lat.md/overview.md`, then the page that covers your change.
- The glossary `GLOSSARY.md` owns the terms. Use them as written. It is a link to `docs/reference/glossary.md`.
- The folder `lat.md/adr/` holds the decisions. Read the ADR before you change what it decided.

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
- The folder `docs` holds the documents for users and their agents: the guide in `docs/guide`, the reference in `docs/reference`, and the skill in `docs/skills`. A change to a command, a flag, a setting, a route, or an output line updates them in the same commit.
- The folder `lat.md` is the knowledge base of this repo, in the format of lat.md. A change to the behavior, the architecture, or a decision updates it in the same commit. The section "Conventions" of `lat.md/development.md` gives the format of `lat.md/` and of `docs/`.
- The long reason behind code lives in a section of `lat.md/`, and the code links to it with a one-line comment `// @lat: [[page#Section]]`.
- The pages of `lat.md/` and `docs/` carry no date and no change log: the Git history is the log. Many pull requests are open at once, and a line that every pull request adds makes every other one conflict.
- A pull request that changes what a user gets adds a changeset: one file in `.sampo/changesets/` that names every crate. The section "Release" of `lat.md/development.md` gives the format and says how a release happens.
- The branch `master` has a merge queue, and the repo has auto-merge. Run `gh pr merge --squash` right after you file a pull request: it enters the queue by itself when its checks pass, and the queue lands it. Never bypass the queue.
