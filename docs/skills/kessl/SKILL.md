---
name: kessl
description: Read, add, and update secrets in the user's kessl vault with the CLI. Use when a task needs a password, an API key, a login code, or another secret from kessl, or must store one there.
---

# kessl

kessl is a vault for passkeys and secrets that the user hosts on their own server. The server holds the vault and answers requests. The CLI asks the server for entries and opens none itself. Each entry has a site, a name, and a secret of one kind, such as a password with a username, an API key, a note, a TOTP key, a passkey, or a seed. An entry is named `<site>/<name>`. The server also makes the next code of a TOTP entry, a key derived from a seed, and new random secrets. It signs with a passkey and never gives out the private key of the passkey.

You reach the vault with a service key. The user makes each service key for one agent and one vault, with the access read only, or read and write. The CLI takes the key only from the variable `KESSL_SERVICE_KEY`. Run `kessl --help` for the commands. When a command fails, read the reason that the CLI prints.

Every secret stays in a pipe. It goes from the output of the CLI into the command that needs it, or from the command that makes it into the CLI. A secret never goes into the conversation, a log, or a command argument, and the service key is a secret too. A pipe is done when every command in it succeeds and no secret shows in your output.

## Take the branch that fits

**You have a service key.** It is in `KESSL_SERVICE_KEY`, or in the place where you stored it. Set the variable from that place for each command of the CLI.

**You have no service key.** Ask the user to make one for you, and guide them. Start with one or two lines that say a key has one of two accesses, read only or read and write, and that the user picks. A user who sets up an agent most likely wants read and write. Pick the place where you will store the key, such as a file that only you read. Then give the user the command for a new service key from `kessl --help`, with the access they picked, a name such as your own name and the machine, and its output sent into your place. The command makes a read-only key unless it asks for write. When the vault has a PIN, kessl asks the user for it to confirm the key. The CLI prints the key once, into your place, so the key never passes through the conversation.

**The CLI refuses your key.** The user removed the key, the key opens another vault, or the key is read only and the command writes. Tell the user, and ask for a new key as in the branch above.

**The CLI cannot reach the server.** The server runs on another machine, or it does not run. Ask the user to start the server, or to give you its address. Then give the address to the CLI as `kessl --help` says.

**You read a secret.** Pipe it from the CLI into the command that needs it. The CLI ends a secret that it prints with one line end, so strip it when the command takes the exact bytes. An answer as JSON holds the secret too, so keep only the field you need, such as the username, in the pipe.

**You add an entry.** Pipe the secret into the CLI from the command that makes it. The CLI can also get a random secret from the server for that. The CLI drops one line end from a secret that it reads.

**You update an entry.** Replace its secret in place. A new entry with a name that its site already has is a second entry, not an update.
