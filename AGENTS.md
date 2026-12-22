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
cargo publish --workspace --dry-run
```

A change to `lat.md`, `docs`, or `site` also runs these commands inside the `site` folder. They need Node and pnpm. The command `pnpm lat` runs `lat-core check` on `lat.md/`.

```sh
pnpm install
pnpm lat
pnpm build
```

## Rules of this repo

- Wrap existing crates. kessl has no cryptography of its own.
- Every kind of entry is equal. A new kind adds a variant and its use, and it changes no storage code and no other kind.
- `cargo test` passes on a machine with no `/dev/uhid` and no TPM. A test that needs one of them has `#[ignore]` and says what it needs.
- The folder `docs` holds the documents for users and their agents: the guide in `docs/guide`, the reference in `docs/reference`, and the skill in `docs/skills`. The folder `site` publishes them at `/docs`, next to the landing page. A change to a command, a flag, a setting, a route, or an output line updates them in the same commit.
- The folder `lat.md` is the knowledge base of this repo, in the format of lat.md. A change to the behavior, the architecture, or a decision updates it in the same commit. The section "Conventions" of `lat.md/development.md` gives the format of `lat.md/` and of `docs/`.
- The long reason behind code lives in a section of `lat.md/`, and the code links to it with a one-line comment `// @lat: [[page#Section]]`.
- The pages of `lat.md/` and `docs/` carry no date and no change log: the Git history is the log. Many pull requests are open at once, and a line that every pull request adds makes every other one conflict.
- A pull request that changes what a user gets adds a changeset: one file in `.sampo/changesets/` that names every crate. The section "Release" of `lat.md/development.md` gives the format and says how a release happens.
- The branch `master` has a merge queue, and the repo has auto-merge. Run `gh pr merge --squash` right after you file a pull request: it enters the queue by itself when its checks pass, and the queue lands it. Never bypass the queue. Never merge the release pull request from `release/master`, because its merge publishes to crates.io and deploys the site. CI approves it, and only the user merges it.

<!-- BEGIN orckales (template 1) -->

## Oracle tests

This repository tests its design with Orckales. An oracle captures the code's design as laws and enforces them against an independent model. Work oracle first, production second.

**Who owns what.** The laws belong to the people who maintain this repository: what the code promises, the authority for each promise, and its limits. Propose a law, but do not adopt or change one without their approval. The production code that the oracles own is yours. Whenever you change it, write the fast, small version, as an optimizing compiler for the oracle would. Anything that keeps every oracle passing is allowed, so a big refactor is fine when it makes the code better. The oracle is the review. Keep the change in proportion to the task. Improve the code that the work touches, and when you see a larger win elsewhere, offer it.

**How the work goes.**

- **Probe first.** Before you propose anything, call the real code with small programs and show what they print. Every law and every finding comes with a probe that can be rerun.
- **Propose the laws, then build only the approved ones.** Each law is a "For every ..." sentence with where its promise is written: the docs, a test, or a maintainer's decision. A question that nobody has decided is fine. State it as a limit.
- **Red first, like TDD, but the oracle goes red.** A bug becomes a law and a history that fail on the unchanged code. Then fix production at once, and show the run going green.
- **Never weaken or quarantine an oracle.** No `#[ignore]`, no `#[should_panic]`, no loosened expectation, no `#[mutants::skip]`, and no switch that turns a check off.
- **Build the strongest model the laws need.** Compare every observable result they speak about. The model states the rule a user relies on, never the code's algorithm, even when the docs describe that algorithm. Give each law a calibration: a wrong answer that the check must reject.
- **Run the properties with `cargo test`, then run the gap check.** A failure prints the law, the smallest counterexample, and a `replay:` line. The gap check can take minutes. Start it in the background with its output in a log at a path of its own, never a fixed path under `/tmp`, and read the new lines every few seconds. Act on a failing baseline first. Stop a run only by the process ID you recorded, never by name.
- **Green is not done.** A gap is a change to the owned code that no law notices. There are no equivalent mutants, so never call one equivalent. Widen the histories or the check until the oracle sees it, and keep going until a bug or a design question turns up.
- **Report classes of bugs.** Give the rule broken, and the measured share of generated inputs that break it. Never call one minor.

**Skills.** Each command prints a skill. Read what it prints in full, and follow it.

- To explore an area of the code or the whole repository, find where an oracle would help, or propose a new one: `cargo orckales skill explore`.
- Before you create or change an oracle, or change production code that an oracle owns: `cargo orckales skill design`.
- Before you review oracle work: `cargo orckales skill review`.
- Before you act on review findings: `cargo orckales skill evaluate-review`.
- Run `cargo orckales lint` after you edit an oracle file. Fix every report.
- Oracle files: `crates/*/tests/*_oracle.rs`. Gap check: `cargo orckales gaps -p kessl-server --all-features` and `cargo orckales gaps -p kessl-core`.

<!-- END orckales -->
