# A vault has one server

No vault has two servers. Every file of a vault has two slots: one for the server key of its server, and one for its recovery key.

A second server could hold a vault, with a server key of its own, as [[0010-each-server-has-its-own-server-key|ADR-0010]] said. The commands `kessl server join` and `kessl server add-server` gave its key a slot in every file, the two servers shared the paired clients through the storage, and `kessl server copy` kept two storages of one vault the same, with delete marks and the later time inside each file, as [[0016-the-later-file-of-an-entry-wins-a-copy|ADR-0016]] said. A recovery had to name the slot to replace with `recover --replace`. All of it served one setup: the same vault on two machines.

Now a vault has one server. The CLI and a phone reach a server on Cloudflare or a local one, and to reach a local server from outside, through Cloudflare Tunnel or Tailscale, is the job of the user. The commands `join`, `add-server`, and `copy` are gone, and so are the flag `--replace`, the delete marks, and the rule of the clocks. The file `meta.age` names its two recipients, the server key and the recovery key, in place of a list.

We rejected the two servers because they cost every write: a look at the list of recipients around each write, a mark for each delete that stays forever, and a copy whose winner the clocks of two hosts decide. Each user paid for a setup that few have, and one server that every client reaches does the same job.

## Consequences

The pieces that one server still needs stay, each for a reason of its own.

- The vault still writes a file only when the storage holds the file that it read. The server answers one request at a time, but `rotate` or `recover` can run beside it, and two commands can run at once. See [[storage#Two writers]].
- The vault still looks at `meta.age` before each write and each delete. A server whose key lost its slot to `rotate` or `recover` then changes no file. See [[storage#The slots]].
- A delete removes the file. No copy from another storage can bring it back.
- The paired clients stay in the storage, because a Worker has no folder of its own and a locked server needs them. No second server shares them now, as [[0020-every-client-pairs-with-its-server|ADR-0020]] had it.
- The commands `recover` and `rotate` print no recipient. That recipient only named the slot for `recover --replace`, and a vault with one server key needs no name: a second run of `recover` replaces the one server key and finishes a run that stopped. See [[0015-a-server-gets-a-new-server-key-in-the-slot-of-the-old-one|ADR-0015]].
- The use counter of a passkey stays zero, as [[0004-passkey-use-counters-are-always-zero|ADR-0004]] decided, for another reason now. A website treats a counter that goes down as a cloned security key and can refuse the login, as [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/#sctn-sign-counter) allows. The vault is plain files that the user copies and restores, and the recovery key opens each passkey with `age` alone. A copy from before some logins would make a counter go down, and a counter would cost a write of the passkey on every login.
- Backup and moving a vault are the job of the user, with any tool that copies files. The recovery key opens every file, and `recover` gives the vault a new server key on the new host.
