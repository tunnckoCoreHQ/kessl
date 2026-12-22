# Server

The server library holds the vault, the locked and unlocked state, and the HTTP API. This page says why it takes its machine from a host, and why it locks the way it does.

## The host gives the machine

The library takes the storage, the key protection, the clock, the prompt, and the PIN as values, so one router runs on a Linux machine and on Cloudflare Workers.

On Workers nothing runs between two requests, the system clock of Rust panics, and there is no file, process, or terminal. So the router and the state start no process, timer, or task, and they read no file, clock, variable, or terminal. Each host gives these parts, from [[crates/kessl-server/src/machine.rs]] on Linux and from [[crates/kessl-server/src/cloudflare.rs]] on Workers:

| Part | A Linux machine, through the CLI | Cloudflare Workers |
| --- | --- | --- |
| Key protection | `systemd-creds --user`, with the TPM | The secret `KESSL_SERVER_KEY`, with no PIN |
| Clock | The system clock | The clock of JavaScript |
| Prompt | A pinentry program, or none | None |
| Listener | The socket of the vault, and TCP with `--listen` | The fetch handler |

The host also tells the router how each request came, with [[crates/kessl-server/src/server.rs#Via]]. Only a request over the socket pairs with no pairing code. See [[clients#Pairing]].

### The key protection

A host seals the server key at rest. On a Linux machine, the PIN encrypts the server key first, so an unlock needs the machine and the PIN, as [[0006-the-pin-and-the-machine-open-the-server-key]] says.

The server seals the server key before it writes `vault/meta.age`, so a key protection that fails leaves no vault that nobody can open. With no PIN, the key protection seals the text of the server key itself, and the Worker takes this path.

The module [[crates/kessl-core/src/vault/server_key.rs]] holds both forms and the check of a new PIN. The commands of `kessl server` and the server seal and open the server key with it, and the Worker opens its secret with it through the server. It tells the two forms apart by the unsealed bytes, because a PIN file is an `age` file, and the server asks it only whether the server key has a PIN. The server unseals once for an unlock, for its prompt, and for a new service key, and it tries each PIN of the prompt on those bytes, so the key protection runs once. The `Error` of `kessl-server` keeps its variants for the PIN, because the router matches on them. See [[0023-one-core-crate-holds-the-vault-the-settings-and-the-client#The sealed server key]].

A seal picks the work factor of `scrypt` for about one second on its machine. An open takes any file up to a fixed limit, because the default of `age` measures the machine again: a machine that is busy at that moment then refuses the file of its own server key.

### The clock

The library reads no clock, because the system clock of Rust panics on `wasm32-unknown-unknown`. Every time comes from the host, also the time of each CTAP request and the creation time of a new passkey.

The idle lock reads the clock with its parts of a second, so it never locks before the whole idle time is over. The handlers take whole seconds.

## A new vault

One function, [[crates/kessl-server/src/server.rs#init]], makes the vault of every host. So a Linux machine and the Worker make it in the same order, and the tests run that order in process.

- The server key is sealed first, as [[server#The host gives the machine#The key protection]] says.
- The pairing code of the first client comes before the vault, so a storage that fails there leaves no vault whose keys nobody got.
- When no vault is made, also because the storage holds one already, the pairing code goes again. So the token of the route that makes the vault gives no client of a vault that it did not make.

Only a host with no socket asks for a first client. A Linux machine asks for none, because its first client pairs itself over the socket. The test [[crates/kessl-server/tests/clients.rs#a_new_vault_pairs_its_first_client_and_a_second_one_takes_its_code_back]] runs the first client of the Worker in process, so the checks need no `wrangler` for it.

## Locked and unlocked

One mutex holds the open vault and the security key, and `None` is the locked state. Every request for an entry and every CTAP request holds it from its start to its answer.

So the server answers those requests one at a time. A lock drops the vault and the security key together, and the security key keeps its state between the requests of one login. An unlock of an unlocked server does nothing, and it checks no PIN. See [[crates/kessl-server/src/server.rs#Server]].

## Passkeys are a feature

The passkey logic is in `kessl-fido`, under the AGPL 3.0, so the server links it only with its cargo feature `passkey`. See [[0026-only-the-code-on-soft-fido2-is-under-the-agpl]].

Without the feature, the server answers `POST /v1/ctap` with `501` and `no_passkeys`, and it asks for no PIN first. It refuses an entry of the kind `passkey` the same way, because it cannot read the credential to check its site and its id. Both answers come from [[crates/kessl-server/src/passkey.rs]], so the router and the handlers are the same with and without the feature.

## The prompt

A locked server asks the user for the PIN when a request needs an entry, so a login in a browser works with no command first. See [[0011-a-locked-server-asks-the-user-for-the-pin]].

- One prompt shows at a time, also with the prompt for a new service key, and the requests that come wait for its answer.
- After a cancel, three wrong PINs, or a prompt that did not show, the server shows no prompt for 30 seconds. So a client that asks again and again does not fill the screen.
- The server drops a request that its client ended, and its prompt goes away with it. The bridge ends its call when the browser cancels.
- Each new service key shows the prompt too, also on an unlocked server, and the PIN opens the server key for that one request. See [[0024-every-new-service-key-needs-the-pin-of-the-user]].

One module, [[crates/kessl-server/src/server/pin.rs#UserPin]], asks for the PIN for an unlock and for a new service key. So the two share one prompt at a time and one wait of 30 seconds because they call the same module, and no caller keeps that rule by itself.

The pinentry program of a Linux machine gets the name of a new service key in its text. A control character of the name shows as U+FFFD, and a `%` goes as `%25`, so a name cannot add a line or change how the access reads.

## The idle lock

The server locks itself after its idle time with no use of an entry. The library starts no timer, so it looks before each request, and a host that has a timer looks from it too.

The middleware that looks runs before the token check, so the first request after the idle time finds a locked server. On a Linux machine, the timer [[crates/kessl-server/src/machine.rs#start_idle_timer]] also looks once each second, so the server key leaves the memory one second after the idle time at the latest. On Workers, the server key stays in memory until the next request, which finds it locked. See [[0009-an-unlocked-server-locks-itself-after-idle-time]].

Only a use starts the idle time again. A request for the status, a request with a service key, and a CTAP request that uses no passkey do not, so a status bar or a browser that asks every security key keeps no server unlocked. A vault with no PIN has no idle lock, because its server would unlock again by itself.

## The bearer of a request

A request sends the client token of a paired client or a service key. A service key opens its own copy of the vault for that one request, so a locked server answers it and stays locked.

The handler of an entry asks [[crates/kessl-server/src/server.rs#Server#vault_for]] for its vault. A client token gets the vault of the unlocked state, and a service key gets its own. Both hold the one mutex, so the server still answers one request at a time. See [[0013-a-service-key-opens-the-vault-with-no-user-there]].

## The route table

One table in [[crates/kessl-server/src/api.rs#routes]] names each route with its method, its path, its handler, and the access that a paired client and a service key need. The router and the token check both read it.

Each path is written once. A row that names no access is for a client with the access `full` and for no service key, so a new route is closed to every other bearer until its row says otherwise. A request that no route takes gets the same default: only a client with the access `full` sees `404` or `405`, and every other bearer gets `401`. The test [[crates/kessl-server/tests/api.rs#each_route_lets_through_only_the_bearers_that_it_names]] runs every route against every kind of bearer.

The token check alone decides which row takes a request, and it answers every request that no row takes, so the router of `axum` sees only the requests of its rows. That router has rules of its own: it takes an empty segment in the middle of a path, and it answers `HEAD` with the handler of `GET`. A `{site}` or `{id}` of a row takes only a segment that is not empty, and no row takes `HEAD`. The oracle [[crates/kessl-server/tests/route_access_oracle.rs]] holds these rules over generated methods, paths, and bearers.

The token check reads the body of a request before it refuses it, up to the longest body that the server takes. A server that answers first closes the connection, and a client that still sends its body then reports that no server answers.

The route of one entry takes its site as one segment of the path, `/v1/entries/{site}/{id}`. So `POST /v1/entries` refuses a new entry with an empty site with `bad_request`, as the CLI refuses a name with no site.

## On a Linux machine

The command `kessl server` of the CLI runs the pieces of the module `machine`. It makes no vault without a PIN, and it listens on a socket that only its account can open.

The commands are in the CLI and not in the library, so the Worker builds no command line, no questions in a terminal, and no QR codes. The module `machine` holds what is the job of the Linux host and not of one command: the key protection, the file of the server key, the idle timer, and the listeners. See [[0025-the-server-crate-is-a-library-and-kessl-server-runs-it]].

- A new vault takes its PIN from `KESSL_PIN`, else from a terminal. With neither, the command stops and says to run `kessl server init`, so no service makes a vault without a PIN.
- The file `server.key` holds the sealed server key, and [[crates/kessl-server/src/machine.rs#ServerKeyFile]] owns it. A command that makes a server key stops when the file is there, before it asks for the PIN. A command makes the folder of the vault before it changes the storage, so a folder that it cannot make leaves the storage as it was. A new server key or a new PIN goes to `server.key.new` first and then takes the place of the file with a rename, so the folder never holds half a file.
- The folder of the socket gets the mode `0700` at each start. Only the account that made a folder can set its mode, so a folder that another account made stops the start.
- The file `<vault>.lock` beside the socket holds a lock while the server runs, so a second server of the vault stops. The next server removes the socket file of a server that stopped.
- The server needs `XDG_RUNTIME_DIR`, and it uses no other folder, because another account can make a folder in a shared place first. See [[0014-a-server-listens-on-a-unix-socket-and-on-tcp-only-when-asked]].

## On Cloudflare Workers

The Worker puts the router behind one Durable Object, so one instance answers every request, and the security key keeps its state between the requests of one login.

A Worker has no socket and no terminal, so the route `POST /v1/init` makes the first vault and gives the pairing code of the first client, as [[server#A new vault]] says. It takes the token in the secret `KESSL_INIT_TOKEN`, because the vault has no client yet. Cloudflare removes an idle Durable Object from memory, and the next request starts the server again, unlocked, so a lock lasts only until then.

The build command of [[crates/kessl-server/wrangler.toml]] turns on no passkeys. The user who deploys a Worker picks them, and with them the AGPL 3.0 for that build.
