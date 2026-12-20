# Passkeys

The server signs each login, and the bridge only carries the requests of a browser to it. This page gives the contract between the two and the facts that Chromium needs from a security key.

## Who signs

The server holds the passkeys and runs the passkey logic, and the bridge holds no key. So a passkey is an entry like every other kind, and any client can carry a CTAP request. See [[0002-the-server-runs-the-passkey-logic]].

The passkey logic and the loop of the bridge are in `kessl-fido`, the one crate that uses soft-fido2. See [[0026-only-the-code-on-soft-fido2-is-under-the-agpl]].

## The passkey rules of the server

One module, [[crates/kessl-server/src/passkey.rs]], holds every rule of the server for the kind `passkey`. The handlers of the entries call it for an entry of every kind, so no handler names a kind.

- The site of a passkey entry is the site of its credential, and its id is the hex of the credential id. A passkey that breaks this is one that no login finds, so the server refuses such a passkey from a client with `invalid_secret`.
- A read shows a passkey with its kind alone, because the server never gives a credential. The contract in `kessl-core` holds the shape of that answer, and the module picks it.
- The module also answers the route of the bridge, as [[passkeys#One CTAP request]] says. A new passkey there takes its id by the same rule.
- Without the feature `passkey`, the module answers a passkey of a client and the route of the bridge with `501`. See [[server#Passkeys are a feature]].

## The bridge and the server

The bridge sends each CTAPHID `CBOR` message to `POST /v1/ctap`, and it acts on the HTTP status of the answer alone.

- While a call runs, the bridge sends a keepalive packet every 100 milliseconds. Chromium drops a security key that writes nothing for 20 seconds, and a locked server can wait for the user to type the PIN.
- The answer `202` is a silence. The bridge writes no answer and keeps sending keepalive packets. Only a cancel of the browser ends it, because Chromium ends the login for every security key when a touch request fails.
- Every other answer, and no answer in two minutes, gives the browser the CTAP status `0x7F`, inside a CTAPHID `CBOR` answer. So the browser reads a CTAP error, and not a CTAPHID error.
- A cancel of the browser closes the call. The server then drops the request, and its prompt goes away.
- The bridge answers `INIT` and `PING` itself, and it refuses U2F without a call to the server.
- The kernel keeps at most 63 unread packets of the bridge for a browser, and 31 the other way, and drops the rest. So the bridge waits one millisecond after each packet that it writes, and it reads every millisecond. An answer of an ML-DSA-65 passkey has up to 92 packets.

## What a browser sees

Chromium decides how a login goes from what a security key reports and from what it answers. The function [[crates/kessl-fido/src/passkey.rs#config]] sets what the security key reports.

- The security key has no security key PIN and reports user verification that is always on. So a browser asks for no PIN, and the PRF output of a passkey never changes. See [[0003-an-unlocked-server-answers-without-asking]].
- It stays silent for a login that asks for user presence and finds no passkey, and for the touch request of Chromium. An answer there would end the login for every security key of the computer. See [[0007-a-security-key-that-nobody-touched-says-nothing]].
- A probe gets `NoCredentials` at once. Chromium probes when a website lists two or more passkeys, because the security key reports no `maxCredentialCountInList`.
- The use counter of a passkey is always zero, because a copy of the vault from before some logins would make it go down. See [[0004-passkey-use-counters-are-always-zero]] and [[0027-a-vault-has-one-server]].
- A new passkey is marked as able to be backed up, because the recovery key opens it with `age` alone, and the user copies the files of the vault.
- A login with several passkeys of one site answers with the newest one, and the browser reads the others with `getNextAssertion`. The creation time of a passkey comes from its request, because the library reads no clock.
- The security key runs `getInfo`, `makeCredential`, `getAssertion`, `getNextAssertion`, and the key agreement of `hmac-secret`. It refuses every other request, so a browser cannot reset the vault.

## One CTAP request

The passkey logic calls its storage with no `async`, and the vault is `async`. So the server loads the passkeys of the site first, runs the request in memory, stores what changed, and only then answers.

A request that names no site, such as `getInfo`, runs with no passkeys. A new passkey is an entry of the vault before the browser gets the answer. See [[crates/kessl-server/src/passkey.rs#answer]].
