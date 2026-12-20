# A service key opens the vault with no owner there

A service key opens a file in the storage that holds the server key, so a locked server answers an agent for one request.

A locked server holds no server key, so it refuses every request for an entry until the owner unlocks it. An agent that works alone cannot unlock it, and a request that waits for the owner stops the agent. Now the owner makes a service key for each agent: a key pair of `age`, with a name and the access `read` or `write`. The storage keeps the server key in one `age` file for each service key, with a slot for that service key. A request that sends the service key opens that file, and the server answers it with the server key from the file, for this one request. The server stays locked for every other client.

We rejected a token that a check lets past the lock. A locked server would then keep the server key in memory to answer it, and "locked" would be a rule in the code and no fact of the encryption. We rejected a file in the folder of the server's own files, because a server on another host has no such folder. The files are in the storage beside the vault, and the owner manages them through the HTTP API.

## Consequences

A service key is stronger than a lock and weaker than the encryption.

- A lock does not stop a service key. Only removing its file does, or a new server key, which makes every service key useless.
- The access limits what the HTTP API gives. It is no limit of the encryption: a service key and a copy of the storage together give the server key, and so every entry.
- A service key gives no lock, no unlock, no CTAP request, and no request for the service keys themselves. So an agent cannot make a key for itself or for another agent.

[[0024-every-new-service-key-needs-the-pin-of-the-owner|ADR-0024]] adds the PIN of the owner to each new service key: an agent asks for its key, and the owner confirms it.
