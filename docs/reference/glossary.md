---
description: The terms of kessl, one meaning each
---

# Glossary

This glossary owns the terms of kessl: the vault, the keys, the server, and its clients. Use one term for one concept, and repeat it.

## Language

### The people

**User**:
The person who keeps the vault. The user holds the PIN and the recovery key, pairs the clients, and confirms each new service key.
_Avoid_: Owner, admin

**Agent**:
A program that works for the user with no person there, such as a coding agent or a CI job. It uses the vault with a service key.
_Avoid_: Bot, service account

### The vault

**Vault**:
The set of encrypted entries that a server holds.
_Avoid_: Store, database, keychain

**Vault name**:
The name that tells one vault from the other vaults of the same machine. It picks the files of the vault and its socket when the user gives no other place. A vault that gets no name has the name `default`.
_Avoid_: Profile, namespace, vault id

**Entry**:
One item of the vault. It has a site, a name, and a secret.
_Avoid_: Item, record, credential, row

**Secret**:
The part of an entry that its kind defines, such as a password, a TOTP key, or a passkey.
_Avoid_: Payload, value, data

**Kind**:
What the secret of an entry is, and so what a server can do with it. All kinds are stored and encrypted the same way.
_Avoid_: Type, category

**Site**:
The name that groups entries. For a passkey, it is the relying party id that the website gives.
_Avoid_: Domain, service, relying party, folder

**Site hash**:
The keyed hash of a site that names the folder of its entries, so the storage shows no site name.

**Copy**:
The work that makes two storages of one vault hold the same files. Of two files of one entry, the later one wins.
_Avoid_: Sync, replication

**Delete mark**:
The file that a deleted entry leaves at its path, with the time of the delete. A copy from another storage does not bring an older file of the entry back over it.
_Avoid_: Tombstone

**Slot**:
A copy of the entry key of one entry, sealed to one key holder. Any one slot opens the entry.
_Avoid_: Recipient stanza, share

### Keys

**Entry key**:
The key that encrypts one entry. Each entry has its own, and each slot holds a copy of it.
_Avoid_: File key, data key

**Server key**:
The key pair that gives a server its slot in every entry. Each server has its own.
_Avoid_: Master key, vault key

**Recovery key**:
A key pair that the user keeps offline. It has a slot in every entry, so it opens the vault when no server can.
_Avoid_: Backup key, master key

**Recipient**:
The public text of a server key or of the recovery key. The vault keeps the list of its recipients, and every file has one slot for each of them.
_Avoid_: Public key

**Client token**:
The secret of one paired client. The client sends it with each request, so the server knows the client. The server keeps only its hash, and its access decides what it is good for.
_Avoid_: API key, password, bridge token

**Service key**:
A key pair that one agent asks for and the user confirms with the PIN, when the vault has one. It opens the vault for each request that sends it, with no user there, also while the server is locked.
_Avoid_: Agent token, API key, service token, service account

**Access**:
What a paired client or a service key may ask a server. A client has `full`, which is every request, or `sign`, which is only the requests of a security key and the state of the server, so it gives the secret of no entry. A service key has `read`, or `write`, which includes `read`.
_Avoid_: Scope, permission, role

**Key protection**:
What seals the server key at rest and unseals it for an unlock. Each host gives its own.
_Avoid_: Keystore, wrapper

**PIN**:
The secret that the user gives to unlock a server and to confirm each new service key: any text of 4 characters or more. The host decides if a vault has a PIN. Then the PIN and the key protection together open the server key.
_Avoid_: Passphrase, password, master password

**Prompt**:
What a host shows to the user to get the PIN: when a request needs an entry and the server is locked, and for each new service key, also while the server is unlocked. Each host gives its own, and a host with no screen gives none.
_Avoid_: Dialog, popup, pinentry

**Security key PIN**:
The PIN that a browser asks for a security key on a login. It is a part of WebAuthn and not the PIN of a vault, and the security key of kessl has none.
_Avoid_: PIN alone, client PIN

### The parts

**Server**:
The part that holds the vault, opens entries with its server key, and answers requests. It runs on a host.

**Host**:
Where a server runs: a Linux machine, where the CLI runs it, or Cloudflare Workers. The host gives the server its storage, its key protection, its clock, and its prompt.
_Avoid_: Platform, backend, deployment

**Client**:
A part that asks a server, such as the CLI, the bridge, or later a phone app or a browser extension. Every client pairs with a server once. A client holds no slot and opens no entry.

**CLI**:
The command-line program of kessl. It is a client of a server and has no use without one. The server is remote, such as a Worker, or local, run by the CLI on a Linux machine with its optional server part, and the other optional part of the CLI runs the bridge.
_Avoid_: The client `kessl`, client binary, command-line client

**Pairing**:
The one step in which a new client gets a name, an access, and a client token of its own from a server. A client on the machine of its server pairs itself over the socket, and a client on another machine pairs with a pairing code. After it, the client keeps the address of the server and its client token, and the user can list the client and remove it.
_Avoid_: Registration, enrollment, login

**Pairing code**:
The secret that lets one new client pair. The user asks for it with the name and the access of the client. It works once, for ten minutes.
_Avoid_: Invite, one-time password, OTP

**Pairing URL**:
The address of a server, then `#` and a pairing code, in one text. A terminal shows it as a QR code too, for a phone.
_Avoid_: Invite link

**Bridge**:
The client that the computer sees as a security key, so that a browser can use the passkeys of the vault. It passes each request of a browser to a server and returns the answer, or stays silent when the server gives none. It is an optional part of the CLI, and it pairs apart from the CLI.
_Avoid_: Authenticator, virtual key, proxy

**Socket**:
The Unix socket where the server of a vault listens for the clients of the same machine and the same account. Each vault has one, and no other account can connect to it or take its place.
_Avoid_: Port, pipe, local address

**Security key**:
The device that a browser asks for a passkey. The bridge shows one to the computer, and the server answers as it.
_Avoid_: Authenticator, token

**Locked**:
The state in which a server holds no server key in memory, so it opens no entry with its own key. A request for an entry with a client token makes it show its prompt, and with no prompt it refuses the request. A request with a service key gets its answer and shows no prompt.

**Unlocked**:
The state in which a server holds its server key in memory and answers without asking the user. A new service key still needs the PIN when the vault has one.

**Idle time**:
How long a server stays unlocked with no use of an entry.
_Avoid_: Timeout, TTL, session

**Idle lock**:
The lock that a server gives itself when its idle time is over.
_Avoid_: Auto-lock, timeout

### Settings

**Setting**:
A value that tells a part where a thing is or how to run, such as the address that a server listens on. It comes from a flag, a variable, the config file, or its default. For a client, its pairing gives the address of the server before the default. A secret is never a setting.
_Avoid_: Option, preference, parameter

**Config file**:
The file in the folder of a vault that gives settings by their names. Each part takes only its own settings from it.
_Avoid_: Settings file, rc file, dotfile

### Using entries

**Use**:
A request that a server answers from its vault: it lists, reads, stores, changes, or removes entries, or it makes a passkey or signs with one. A request for the status and a request that the server refuses are no use.
_Avoid_: Activity, access

**Passkey**:
The kind whose secret is a WebAuthn credential. The server signs with it and never gives the private key to a client.

**PRF output**:
A value that a passkey gives for an input of a website. The same passkey and the same input always give the same value.

**Probe**:
A login that asks for no user presence. A browser sends it to learn if the security key holds a passkey of a list.
_Avoid_: Silent probe, silent request

**Touch request**:
A request that a browser sends to a security key only to wait for a touch.

**Silence**:
No answer to a request, the way a security key that nobody touched gives none. The security key stays silent for a login that finds no passkey and for a touch request.
_Avoid_: Timeout

**Seed**:
The kind whose secret is random bytes that derived keys come from.

**Derived key**:
A value that the server computes from a seed and a context. The same seed and the same context always give the same value.

**Generator**:
The function of the server that makes a new random secret from a recipe.

**Recipe**:
The description of what a generator makes, such as a length and a set of characters.
_Avoid_: Profile, preset, template
