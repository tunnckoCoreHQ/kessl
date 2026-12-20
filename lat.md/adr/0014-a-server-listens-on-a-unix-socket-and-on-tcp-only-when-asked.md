# A server listens on a Unix socket, and on TCP only when asked

A server listens on the Unix socket of its vault, and on a TCP address only with `--listen`.

A server listened on `127.0.0.1:7377` with no TLS. Every process of every user of the machine could reach that port. A user who listened on the port while the server was down got the client token from the next request of a client. Now a server listens on one Unix socket for each vault, `$XDG_RUNTIME_DIR/kessl/<vault name>.sock`. The login makes that runtime folder for one user and closes it to every other user, so no other user connects to the socket or puts a socket of their own in its place. The bridge and the client use the socket of their vault when they get no address. So the file `server.address`, which told them the port, is gone.

A client on another machine still needs TCP. The flag `--listen` of the server adds a TCP address, and the flag `--server` of the bridge and of the client picks one. TCP has no TLS yet, so the owner must protect that path.

We rejected TLS on the local port. It needs a certificate that every client knows, and the port stays open to every local process. We also rejected a socket in a shared folder, such as `/tmp`, for a user who has no runtime folder: another user can make that folder first. So with no `XDG_RUNTIME_DIR`, a server stops with an error, and so does a bridge or a client that gets no address.
