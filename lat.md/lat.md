# kessl

This vault says how kessl is built and why: the reasons, the boundaries, and the decisions that the code cannot say. The source, the manifests, and the file tree say the rest.

The documents for users of kessl are not in this vault. They are in [[docs/index.md]], for the docs site and for the agents that use kessl. The glossary at [[docs/reference/glossary.md]] owns the terms, and the root `GLOSSARY.md` is a link to it.

## Reading order

Read [[overview]] first, then the page that covers your change.

## Pages

Each page covers one part of kessl and stays short. A page explains a reason or a limit, and it links to the code for the rest.

- [[overview]]: what kessl is for, the crates, and the rules between them
- [[server]]: why the server library takes its machine from a host, and how it locks
- [[storage]]: why the vault is one file for each entry, and how two writers share it
- [[clients]]: how a client finds a server, picks its token, and pairs with it
- [[settings]]: why one module owns the settings, and how a Linux machine finds the folders
- [[passkeys]]: the bridge, the server, and what a browser needs from a security key
- [[webassembly]]: what compiles for Cloudflare Workers, and why
- [[development]]: the tests that need a real machine, the conventions, the merge, and the release
- [[adr]]: the decisions
