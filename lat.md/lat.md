# kessl

This vault says how kessl is built and why. kessl is a post-quantum vault for passkeys and secrets that people host themselves: a server, a client `kessl`, and a bridge.

The documents for users of kessl are not in this vault. They are the pages in `docs/`: the client, the settings, the HTTP API, Nix, the deploy to Cloudflare Workers, the Linux pages, and the skills in `docs/skills`.

## Reading order

Read [[overview]] first, then the page that covers your change.

1. [[overview]] says what the project is for and where each part starts.
2. [[structure]] says where each part lives and what each module owns.
3. [[architecture]] says what each crate owns, how a request flows, and the contracts between the parts.

## Pages

Each page covers one topic. The root `GLOSSARY.md` owns the terms, and every page uses them as written.

- [[overview]]: the purpose, the stack, the key concepts, and the entry points
- [[structure]]: the directory tree, the key files, and the module boundaries
- [[architecture]]: the storage, the kinds, the data flow, the contracts, and the key abstractions
- [[development]]: the checks, the tests that need a real machine, the merge queue, the changesets, and the releases
- [[webassembly]]: what compiles for WebAssembly, and what does not yet
- [[adr]]: the decisions that shaped the design
