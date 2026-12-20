# Each server has its own server key

Each server of a vault makes its own server key, and a server that holds the vault gives it a slot in every file. Superseded by [[0027-a-vault-has-one-server|ADR-0027]].

Two servers can hold one vault, such as one on the machine of the user and one on another host. Each server makes its own server key, and a server that holds the vault gives the recipient of the new key a slot in every file. We rejected one server key for both servers: its secret text would travel between the hosts, each host would seal the same key, and a host that leaks it could not lose its slot alone. The list of recipients in `meta.age` already had no fixed length, so the format did not change.

The cost is on the writes. A new server needs every file written again, and a server that runs looks at the list of recipients around each write, so it leaves no file that the new server cannot open.

Superseded by [[0027-a-vault-has-one-server|ADR-0027]]: no vault has two servers, so no second server key gets a slot, and every file has one slot for the server key and one for the recovery key.
