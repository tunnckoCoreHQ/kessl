---
name: kessl
description: Get a service key of your own for the owner's kessl vault, then read and store secrets with it through pipes. Use when a task needs a secret from the owner's kessl vault, such as a password, an API key, or a login code, or must store a secret there.
---

# kessl

The owner keeps secrets in a kessl vault, and the client `kessl` asks the owner's server for them. You use the vault with a **service key** of your own: a key that the server gives to one agent, with the access `read`, or `write`, which includes `read`. `kessl --help` lists the commands, and `kessl <command> --help` gives the arguments and flags of one.

Every secret stays in the pipe: it goes from the standard output of one command into the standard input of the next, or into a file of mode 600. A secret never reaches the conversation, a log, or the arguments of a command. Your service key is a secret too.

Do the steps in order. Each step ends at its **Done** line, and its list says what to do for each exit code of `kessl` that can come. `kessl` writes the reason of a failure on the standard error, with no secret in it.

## 1. Find your service key

A service key opens one vault. Your key file for a vault is:

```sh
key_file="${XDG_CONFIG_HOME:-$HOME/.config}/kessl-agents/<agent>/<vault>.key"
```

`<agent>` is your own short name, the same on each run, such as `claude-code` or `codex`. `<vault>` is the vault name for the folder you work in: the first field of the command that prints which vault the client uses.

Your service key is in the variable `KESSL_SERVICE_KEY` when the owner set it for you, or in your key file from an earlier run. When neither one exists, go to step 2. Else check each one that exists, the variable first, with the command that prints the status of the server. Give a key from the file in the same command line, so it is only in the environment of that one command:

```sh
KESSL_SERVICE_KEY="$(cat "$key_file")" kessl <command>
```

**Done**: the exit code is `0`, whatever the command prints. The key that passed is your key for step 3.

- `6`: the server refuses the key. The owner removed it, or it is the key of another vault. Check the other one, else go to step 2.
- `7`: no server answers. Tell the owner that the kessl server of the vault does not answer, and stop.

## 2. Get a service key

Pick the name and the access of the key:

- The access is `read`. It is `write` only when the task adds, changes, or removes an entry.
- The name is your short name and the name of the machine from `uname -n`, such as `claude-code@laptop`, so the owner knows the key in the list of service keys.

Before you ask, tell the owner in one line what comes:

> kessl asks you for the PIN of the vault `<vault>` now: type it to give me the service key `claude-code@laptop` with the access `read`, or cancel to refuse.

Then make the key with the command for service keys. Unset `KESSL_SERVICE_KEY` for it, because a service key cannot make another one. Give it `/dev/null` as its standard input, so it never waits for a PIN in your terminal. The command prints the key once, on its standard output. Send that output into a new file under `umask 077`, and keep the file only when the command succeeds:

```sh
umask 077; mkdir -p "${key_file%/*}"
env -u KESSL_SERVICE_KEY kessl <command> < /dev/null > "$key_file.new"; code=$?
if [ "$code" = 0 ]; then mv "$key_file.new" "$key_file"; else rm -f "$key_file.new"; fi; echo "exit $code"
```

The server asks the owner for the PIN of each new key in its prompt, on the machine of the server, also while the server is unlocked. The prompt names the key and its access, and the command waits up to two minutes for the owner. The PIN unlocks nothing. A vault with no PIN, such as the vault of a Worker, gives the key at once.

**Done**: the exit code is `0`, and step 1 passes with the new key file. From now on, your key is in the key file. A new key replaces the old one there, and a key with the access `write` also reads.

- `5`: no PIN came. The owner canceled, typed a wrong PIN three times, or the prompt did not show. Take it as a no. Tell the owner that the task needs the key, and do the part of the task that needs a secret only after the owner says to try again. The server shows no prompt for 30 seconds after a no, and a command in that time gets `5` too.
- `2` with "the standard input holds no PIN": the server has no prompt, so `kessl` asks for the PIN in its own terminal, and you cannot type it. Tell the owner, and ask them to run the same command in their terminal, with its output into your key file under `umask 077`. Then go to step 1.
- `7`: no server answers, or the owner typed no PIN in two minutes. Tell the owner, and stop.
- `6`: this client is not paired with the server, as on a machine other than the server's, or the owner removed this client. Tell the owner, and stop.
- `1` with "a service key already has this name": add `-2` to the name, or the next number that is free. Tell the owner that kessl asks for the PIN again, and run the command again.

## 3. Read or store a secret

Run each `kessl` command of a pipe with your key, as in step 1: with the key file, set the variable from the file in the command line; with the owner's variable, run `kessl` as it is. An entry is named `<site>/<name>`.

- To read a secret, pipe the standard output of `kessl` into the standard input of the command that needs it. `kessl` ends the value with one line end. Strip it when the command takes the exact bytes.
- To store a secret, pipe it into `kessl` from the command that makes it. `kessl` drops one line end from a secret that it reads, and it has a command that makes a random secret. A new entry with a name that the site already has is a second entry with that name: to change a secret, replace it.
- To get another field of an entry, such as the username in `secret.username`, read the entry with `--json`, and pipe the answer through a filter that keeps that one field. The answer holds the secret too.
- Run each pipe with `set -o pipefail`. When a pipe fails, the line that starts with `kessl:` on the standard error gives the reason. For the exit code of a `kessl` that reads, run the same command again with its standard output sent to `/dev/null`.

**Done**: every command of the pipe exits with `0`, and no secret is in your output.

- `3`: the vault holds no such entry. List the entries of the site, which shows no secret, and take the right name.
- `4`: more than one entry of the site has the name. The error lists their ids. Name the entry `<site>/<id>`.
- `6`: the server refuses your key. When step 1 still passes, the key has the access `read`, and the command needs `write`: go to step 2 for a key with the access `write` and a new name. Else go to step 2.
- `2`: the arguments are wrong, or the standard input held no secret. Fix the command.
- `7`: no server answers. Tell the owner, and stop.
- `1`: another failure, such as an entry of another kind. Read the reason, and fix the command.
