# The PIN and the machine open the server key

An unlock needs the machine and the PIN: the PIN encrypts the server key, and the key protection seals the result.

Each entry already has its own entry key: `age` makes a new one for each file, and the server key and the recovery key only wrap it. The weak point was the server key at rest. The key protection sealed it to the machine alone, so whoever started the machine as that user opened the whole vault. Now a PIN encrypts the text of the server key first, with the `scrypt` recipient of `age`, and the key protection seals that result. So an unlock needs the machine and the PIN.

On a Linux machine every vault has a PIN: the commands `kessl server init` and `kessl server run` have no way to make a vault without one. The cost is a start with a person: a server starts locked and waits for an unlock. A machine that must start with no person there gives the PIN to `kessl server run` in the variable `KESSL_PIN`.

The host decides if a vault has a PIN, and the server library still makes and opens a server key with none. A server on Cloudflare Workers later protects the server key with a secret of the Worker alone, because no person is there to give a PIN.

A PIN is any text of 4 characters or more, because the user types it often. It can be this short because the sealed file on another machine gives no way to guess the PIN. On the machine itself, whoever runs under the account of the user can unseal the file and guess a short PIN, so a longer PIN protects better there.

We added no new key above the server key: the PIN changes how the server key is kept, so no entry file changes. The recovery key has no PIN, because the user keeps it offline.
