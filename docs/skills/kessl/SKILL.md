---
name: kessl
description: Get a service key of your own for the user's kessl vault, then read and store secrets with it through pipes. Use when a task needs a secret from the user's kessl vault, such as a password, an API key, or a login code, or must store a secret there.
---

# kessl

The user keeps secrets in a kessl vault on their own server, and the CLI asks the server for them. You reach the vault with a service key of your own, with the access `read`, or `write`, which also reads. Run `kessl --help` for the commands and the help of each one. When a command fails, read the reason that the CLI prints. Then fix the command, or tell the user the reason and stop.

Every secret stays in a pipe. It goes from the output of one command into the input of the next, or into a file of mode 600 that only you read. A secret never reaches the conversation, a log, or a command argument. Your service key is a secret too, and the PIN goes from the user to kessl, never through you.

## 1. Use your service key

The CLI takes a service key only from the variable `KESSL_SERVICE_KEY`. Use the key in it when the user set it for you. Else use the key in your key file from an earlier run. Set the variable from the file in each command of the CLI, so the key reaches no other program. Keep one key file for each vault, at the same path on every run, such as `~/.config/kessl-agents/<agent>/<vault>.key`, where `<agent>` is your own short name and `<vault>` is the vault that the CLI says it uses.

The step is done when a command of the CLI succeeds with the key. When you have no key, or the CLI refuses it, go to step 2. The CLI refuses a key that the user removed, a key of another vault, and a key with the access `read` for a command that stores.

## 2. Ask for a key of your own

1. Pick the smallest access: `read`, or `write` only when the task adds, changes, or removes an entry.
2. Name the key after yourself and this machine, such as `claude-code@laptop`, so the user knows it in their list of keys.
3. Tell the user in one line that kessl asks them for the PIN now to give you this key with this access, and that they can refuse.
4. Ask for the key with the CLI, with `KESSL_SERVICE_KEY` unset and an empty standard input. A service key cannot make another key. When the vault has a PIN, kessl asks the user for it, and the CLI waits up to two minutes for the answer.
5. The CLI prints the key once. Send it straight into a new key file, and keep the file only when the command succeeds.

When the CLI fails because the standard input holds no PIN, the server has no prompt of its own. Ask the user to run the same command in their terminal, with its output into your key file. When the user refuses, take it as their answer, and ask again only when the user says so.

The step is done when your key file holds the new key and step 1 passes with it.

## 3. Read and store secrets

To read a secret, pipe the output of the CLI into the command that needs it. To store a secret, pipe it into the CLI from the command that makes it. The CLI ends each secret that it prints with one line end, and it drops one line end from each secret that it reads. An answer as JSON holds the secret too, so keep only the field you need in the pipe.

The step is done when every command of each pipe succeeds and no secret shows in your output.
