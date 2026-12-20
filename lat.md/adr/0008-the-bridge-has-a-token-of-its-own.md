# The bridge has a token of its own

The bridge got a token that is good for the requests of a security key only. Superseded by [[0020-every-client-pairs-with-its-server|ADR-0020]].

A server had one client token, and the bridge held it too. So whoever read the token of the bridge could read every password, change every entry, and lock or unlock the server. The bridge needs none of that: it only passes the requests of a browser to the server. Now a server has two tokens. The client token is good for every request, as before. The bridge token is good for `POST /v1/ctap` and `GET /v1/status` only, and every other request with it gets `401`, the same answer as for no token.

The bridge token still gives the work of a security key on an unlocked server, for a site that the request names: the id of each passkey of that site, a signed login and a PRF output with each one, a new passkey, and a new passkey in place of the one of the same site and user. So it limits what a leaked token gives. It does not stop a process that runs as the user of the server on the same machine, because that process can read the file `client.token` too.

Superseded by [[0020-every-client-pairs-with-its-server|ADR-0020]]: the bridge pairs with the access `sign`, and no server has a bridge token.
