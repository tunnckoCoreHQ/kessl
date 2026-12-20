# Decisions

Each page in this folder records one decision that is hard to reverse, with the reason for it. Read the decision before you change what it decided.

A decision that changed stays in the folder. Its page names the decision that replaced it.

- [[0001-one-encrypted-file-for-each-entry-with-slots]]: each entry is one `age` file, with a slot for each key holder.
- [[0002-the-server-runs-the-passkey-logic]]: the bridge passes each CTAP request on, and the server signs.
- [[0003-an-unlocked-server-answers-without-asking]]: the unlock is the one act of consent for a login.
- [[0004-passkey-use-counters-are-always-zero]]: two servers that sign for one passkey cannot count together.
- [[0005-the-license-is-agpl]]: kessl links `soft-fido2`, which is under the AGPL 3.0.
- [[0006-the-pin-and-the-machine-open-the-server-key]]: the PIN encrypts the server key, and the key protection seals the result.
- [[0007-a-security-key-that-nobody-touched-says-nothing]]: two requests get no answer, so Chromium keeps the other security keys.
- [[0008-the-bridge-has-a-token-of-its-own]]: replaced by the decision 0020.
- [[0009-an-unlocked-server-locks-itself-after-idle-time]]: the consent of one unlock ends after the idle time.
- [[0010-each-server-has-its-own-server-key]]: a second server gets a slot for its own server key.
- [[0011-a-locked-server-asks-its-owner-for-the-pin]]: a request for an entry shows the prompt of the host.
- [[0012-every-setting-comes-from-four-places-and-a-secret-is-no-setting]]: the flag, the variable, the config file, then the default.
- [[0013-a-service-key-opens-the-vault-with-no-owner-there]]: a file in the storage gives the server key to one request.
- [[0014-a-server-listens-on-a-unix-socket-and-on-tcp-only-when-asked]]: the socket of the vault, and a TCP address with `--listen`.
- [[0015-a-server-gets-a-new-server-key-in-the-slot-of-the-old-one]]: `recover` and `rotate` keep the other slots.
- [[0016-the-later-file-of-an-entry-wins-a-copy]]: the time inside each file decides a copy.
- [[0020-every-client-pairs-with-its-server]]: each client gets a client token of its own, once.
- [[0021-the-bridge-is-a-command-of-the-binary-kessl]]: the binary `kessl` runs the bridge as `kessl bridge`.
- [[0022-the-worker-is-the-server-crate-built-for-webassembly]]: the target picks the startup of the crate `kessl-server`.
- [[0023-one-core-crate-holds-the-vault-the-settings-and-the-client]]: one crate, `kessl-core`, holds the modules `vault`, `settings`, and `client`.
- [[0024-every-new-service-key-needs-the-pin-of-the-owner]]: each new service key shows the prompt of the host, also on an unlocked server.
