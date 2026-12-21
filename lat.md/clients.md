# Clients

A client holds no slot and opens no entry. It holds the address of a server and a client token. This page says how the CLI and the bridge find a server and pick their token, and why a pairing is safe.

## The address of a server

A client takes the setting `server` first, then the address of its pairing, then the socket of the vault. The module `client` of `kessl-core` owns this order, in [[crates/kessl-core/src/client.rs#Address#of]].

- The socket is `$XDG_RUNTIME_DIR/kessl/<vault>.sock`, the path where the server listens. Without `XDG_RUNTIME_DIR`, a client stops, because a folder in a shared place could belong to another account. See [[0014-a-server-listens-on-a-unix-socket-and-on-tcp-only-when-asked]].
- The crate `ureq` has no transport over a Unix socket, so [[crates/kessl-core/src/client/socket.rs]] gives it one on the traits of `ureq::unversioned`. Those traits can change in a minor version of `ureq`.
- Each request connects to the socket again, so no request goes to a server that stopped. The transport gives `ureq` a shutdown handle, so a cancel of the browser closes a call over the socket as it closes one over TCP.

## The token of a client

One module picks the token of the CLI and of the bridge, and pairs over the socket when there is none, in [[crates/kessl-core/src/client/connection.rs#Client]]. So the two programs cannot drift apart.

- The client token of a pairing goes only to the server of that pairing. A flag that names another server gets no token of the pairing, so the token never leaves for a server that the user did not pair with.
- A client with no token pairs itself only when its address is the socket. With a URL it stops and names `kessl pair <url>` or `kessl bridge pair <url>`, because the server refuses a pairing with no code over the network.
- [[crates/kessl-core/src/client/connection.rs#Client#new]] reads no token file, and [[crates/kessl-core/src/client/connection.rs#Client#connect]] reads it. So the bridge prints the address of its server before a token file that is not there stops it.
- The service key and `KESSL_TOKEN` come from the `Environment` of the settings, not from the process. So a test gives its own variables, as it does for the settings.
- Every error answer of the HTTP API decodes in one place, for the requests of the CLI and for the pairing. So both give the same status, code, and message for the same answer.
- The bridge takes only the address and the token. Each call of the bridge needs an agent of its own, because a cancel shuts that agent down and must end that call alone.

## No HTTP proxy

Every agent of a client comes from [[crates/kessl-core/src/client.rs#Address#client_agent]], which turns off the proxy of `ureq`. TCP has no TLS yet, so an HTTP proxy would get the pairing code, the client token, the PIN, and every secret in plain text.

The CLI, each call of the bridge, and the pairing take their agent there.

## Pairing

Every client pairs with a server once and gets a client token of its own, so the user can stop one client alone. See [[0020-every-client-pairs-with-its-server]].

- A client on the machine of the server pairs itself over the socket, with no pairing code. Only the account of the server can open the socket, and that account could read every file of the server anyway. Over the network, the server refuses such a pairing.
- A pairing URL keeps the code after `#`. A browser sends no fragment to a server, so a pairing URL that someone opens in a browser gives the code to nobody.
- A client token and a pairing code start with the id of their client, so the server reads one file for a request. It reads that file on every request, so a removed client stops at once, also when another process removed it.
- The server keeps a plain SHA-256 of each client token, because a client token holds 32 random bytes that nobody can guess.
- A pairing over the socket keeps no address, so that client always uses the socket of its vault.
- A client name has no control character, no bidirectional control, and no line or paragraph separator, because `kessl clients` prints it in a terminal, and each of these changes the lines or the order of what the terminal shows. A name with U+202E would print backwards.
- A pairing code works while the time of the server is before its end, ten minutes after the code was made, and its end stops at the largest time. A new code removes the files of the codes that ended. The oracle [[crates/kessl-core/tests/clients_oracle.rs]] holds these rules over sequences of calls in time.

## The bridge is a client of its own

The bridge pairs apart from the CLI, with the access `sign`, so a leaked token of the bridge reads no entry.

The flags of `kessl bridge` take the place of the global flags of the CLI with the same names, and the bridge refuses `--json` and `--client-token-file`. So `kessl bridge --help` shows only the settings of the bridge. See [[0021-the-bridge-is-a-command-of-the-binary-kessl]].
