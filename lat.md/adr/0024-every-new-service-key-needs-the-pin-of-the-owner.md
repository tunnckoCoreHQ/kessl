# Every new service key needs the PIN of the owner

Each request for a new service key makes the server ask its owner for the PIN, also while the server is unlocked, and the PIN unlocks nothing.

An agent that reached the socket of the vault paired itself with the access `full`, and on an unlocked server it made a service key with no PIN. The owner saw nothing, and the key kept working after a lock, as [[0013-a-service-key-opens-the-vault-with-no-owner-there|ADR-0013]] says. Now each request for a new service key makes the server ask its owner for the PIN with the prompt of its host, also while the server is unlocked. The prompt names the key and its access. The PIN opens the server key for that one request, and the server stays locked or unlocked as it was. So an agent asks for a key of its own, and the owner gives it with the PIN or refuses it. A host with no prompt takes the PIN in the request instead, as `POST /v1/unlock` does.

We rejected an unlock with the PIN of a new key on a locked server, as the prompt of [[0011-a-locked-server-asks-its-owner-for-the-pin|ADR-0011]] does for an entry. The owner gives one key, and an unlock would also give the entries to every paired client. We rejected the PIN in the request on a host with a prompt, because a client that knows the PIN would then skip the owner.

## Consequences

The owner sees every new key, but a vault with no PIN cannot ask for one.

- A vault with no PIN has no PIN to confirm a key with, as its unlock takes none. It makes the key with no prompt, on an unlocked server only. The server of a Worker has no PIN, so its service keys come with no PIN. A Worker has no socket either, so no client pairs itself there: the owner pairs each of its clients with a pairing code.
- A cancel, the third wrong PIN, and a prompt that did not show make no key, and the request gets `403` with `not_confirmed`. The prompt for a key and the prompt for an unlock show one at a time. After a refusal of either one, the server shows no prompt for 30 seconds.
- The client `kessl` asks for the PIN in its terminal only when the server has no prompt. It reads no `KESSL_PIN` for a key, because the owner types the PIN for each key.
- The list and the removal of the service keys stay as they were: they need an unlocked server, and a locked server asks for the unlock.
