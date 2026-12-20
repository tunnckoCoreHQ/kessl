---
name: kessl
description: Get secrets from the owner's kessl vault and store new ones, with a service key of your own. Use when a task needs a password, an API key, a token, or a login code, or must store a secret.
---

# kessl

The client `kessl` asks the owner's kessl server for secrets. You use it with a **service key**: a key of your own, with a name and an access, that works with no owner there. Set it up once with steps 1 and 2, then use it for every secret with step 3. For the exact commands and flags, read `kessl --help` and `kessl <command> --help`.

Your **key file** holds your service key: `${XDG_CONFIG_HOME:-$HOME/.config}/kessl-agent/<vault>/service-key`, where `<vault>` is the first field that `kessl vault` prints. A service key works only with the server of the vault that made it, so each vault has its own key file.

## 1. Find your service key

Your service key is in the variable `KESSL_SERVICE_KEY` when the owner set it for you, else in your key file. Run `kessl status` with that key in `KESSL_SERVICE_KEY`, as step 3 shows.

- Exit code `0`: done. The key works. Go to step 3 when a task needs a secret.
- No key, or exit code `6`: you have no service key that works. The owner removed it, or it no longer opens the vault. Go to step 2.
- Exit code `7`: no server answers. Ask the owner to start the server, then run this step again.

## 2. Get a service key

Make a service key for yourself with the command `kessl service-key`. Its `--help` gives the arguments.

- **Name**: what you are and where you run, such as `claude-code@laptop`. The owner sees this name in the list of service keys and removes a key by it.
- **Access**: `read`. Ask for `write` only when your tasks must store or change secrets.
- Run the command with `KESSL_SERVICE_KEY` unset. The command needs your own paired client, and the server refuses it to a service key with exit code `6`.
- Make the folder of your key file, and send the output of the command straight into the key file, both under `umask 077`, so only you can read them. The server shows the key in this one answer and never again.

Before you run it, tell the owner in one line what to expect, such as: "I am making a kessl service key named claude-code@laptop with read access. If kessl asks for your PIN, type it to confirm." The server can show its prompt for the PIN on the screen of its machine, and the command waits up to two minutes for the owner. When the server needs no PIN, the key comes at once with no prompt.

Done: the command exits with `0`, and step 1 passes with your new key file.

- Exit code `5`: no PIN reached the server. The owner canceled the prompt, or the server can show no prompt. Ask the owner, and run the command again when the owner is ready. After a cancel, the server shows no new prompt for 30 seconds.
- Exit code `6` with `KESSL_SERVICE_KEY` unset: your client is not paired with the server, or the owner removed it. Ask the owner for a pairing URL, and pair with `kessl pair`.
- Exit code `1` with "a service key already has this name": choose another name.

## 3. Use a secret

Run `kessl` with your service key in `KESSL_SERVICE_KEY` for that one command. A secret goes from `kessl` through a pipe into the command that needs it, and a new secret goes into `kessl` on its standard input:

```sh
key_file="${XDG_CONFIG_HOME:-$HOME/.config}/kessl-agent/$(kessl vault | cut -f1)/service-key"
KESSL_SERVICE_KEY="$(cat "$key_file")" kessl show example.com/alice | some-command --password-stdin
```

Keep every secret, and the service key, out of the conversation, logs, files, and the arguments of a command. A secret lives only in the pipe between `kessl` and the command that uses it.

Done: the command that needed the secret ran, and no secret showed in your output.

- Exit code `3`: the vault has no such entry. Entry names are `<site>/<name>`: list the entries of the site and use the right name.
- Exit code `4`: more than one entry of the site has the name. The error lists the ids: use `<site>/<id>`.
- Exit code `6`: the access of your key does not give the command, such as a store with `read`, or the owner removed the key. For a store, go to step 2 with `write`, then remove your old key with `kessl service-key`, also with `KESSL_SERVICE_KEY` unset. Else go to step 1.
- Exit code `7`: no server answers. Ask the owner to start the server.
