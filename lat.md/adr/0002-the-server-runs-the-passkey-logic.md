# The server runs the passkey logic

The bridge passes each CTAP request to a server, and the server holds the passkeys and signs.

The bridge is the security key that a browser sees, and the usual design puts the passkeys and the signing in that process. In kessl the bridge only passes each CTAP request to a server, and the server signs. So the bridge holds no key, a passkey is an entry like every other kind, and the same server can later answer a phone or a browser extension.
