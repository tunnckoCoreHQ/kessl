---
description: Give an agent a key of its own, so it reads or stores secrets with no person there.
---

# Service keys

An agent that works alone cannot type the PIN. A service key lets it use the vault with no user there. A request with a service key gets its answer also while the server is locked, and the server stays locked for every other client. The agent asks for the key once, and you confirm it with the PIN.

## Make a service key

```sh
kessl service-key add ci                        # prints the service key, once
kessl service-key add deploy --access write
```

The server asks for the PIN in its prompt, also while it is unlocked, and the prompt names the key and its access. The PIN unlocks nothing, so a locked server stays locked. A cancel or three wrong PINs make no key, and then the server shows no prompt for 30 seconds. A server with no pinentry program lets the CLI ask for the PIN in its terminal. A vault with no PIN, such as the vault of a Worker, makes the key with no prompt.

The command prints the key once, a text that starts with `AGE-SECRET-KEY-PQ-1`. No file of the server holds it, so keep it where the agent finds it.

## Use it

The agent puts the key in the variable `KESSL_SERVICE_KEY`, and the CLI sends it in place of the client token. The agent then needs no pairing, only the address of the server.

```sh
export KESSL_SERVICE_KEY=AGE-SECRET-KEY-PQ-1...
kessl show example.com/alice                    # also while the server is locked
```

| Access | Commands |
| --- | --- |
| `read` | `status`, `ls`, `show`, `code`, `derive`, and `gen` |
| `write` | The commands of `read`, and `add`, `set`, and `rm` |

No service key gives `lock`, `unlock`, the service keys themselves, or the work of the security key, so an agent cannot make a key for itself.

## List and remove service keys

```sh
kessl service-key ls                            # ci  read  <id>
kessl service-key rm ci
```

These two commands need an unlocked server, as a command for an entry does. A lock does not stop a service key, and its removal does. A new server key stops every service key too. With a copy of the storage, a service key gives the server key, whatever its access, as the page [Security](../reference/security.md) says.

The file [docs/skills/kessl/SKILL.md](https://github.com/tunnckoCoreHQ/kessl/blob/master/docs/skills/kessl/SKILL.md) is a skill that teaches an agent to ask for its own key and to keep each secret in a pipe.
