---
name: kessl
description: Get a service key of your own for the owner's kessl vault once, then read and store secrets with it. Use when a task needs a password, an API key, a login code, or another secret of the owner, when it must store a secret, or when the owner asks you to set up kessl.
---

# kessl

The client `kessl` asks the owner's kessl server for secrets. You use it with a **service key** of your own: the server gives it to one agent, with the access `read`, or `write`, which includes `read`. With the service key, every command for an entry answers at once and asks the owner nothing. `kessl --help` and `kessl <command> --help` give the exact commands and flags.

The service key and every secret move only through a pipe or a file of mode 600. Never print one into the conversation or a log, and never put one in the arguments of a command.

Your **key file** holds your service key for one vault, because a service key opens only the vault it came from. Set its path in each shell that uses it, with your own short name, such as `claude-code` or `codex`, in place of `<agent>`:

```sh
key_file="${XDG_CONFIG_HOME:-$HOME/.config}/kessl-agents/<agent>/$(kessl vault | cut -f1).key"
```

## 1. Find your service key

Your service key is the variable `KESSL_SERVICE_KEY` when the owner set it for you, else the content of your key file. Check it with `kessl status`, and read the key file in the same command:

```sh
KESSL_SERVICE_KEY="$(cat "$key_file")" kessl status
```

When the owner set the variable, `kessl` takes the service key from it: leave the part `KESSL_SERVICE_KEY="$(cat "$key_file")"` out of the commands here and in step 3.

Done: the exit code is `0`, whatever the command prints. Go to step 3 when a task needs a secret.

- No variable and no key file, or the exit code `6`: you have no service key for this vault, or the owner removed it. Go to step 2.
- The exit code `7`: no server answers. Ask the owner to start the server of the vault, and stop.

## 2. Ask the server for a service key

Set `access` to the smallest access that your tasks need: `read`, or `write` when you must store or change entries. Set `name` to your own short name and this machine, such as `claude-code@$(uname -n)`.

Tell the owner in one line what comes, before you ask:

> A kessl window can ask for your PIN on the machine of the server: type it there to give me the service key `claude-code@laptop` with the access `read`, or cancel to refuse.

Then ask with `kessl service-key add`, with the variable `KESSL_SERVICE_KEY` unset, because a service key cannot ask for another. The command prints the service key this one time, so write it to a new file and keep that file only when the command succeeds:

```sh
umask 077
mkdir -p "$(dirname "$key_file")"
env -u KESSL_SERVICE_KEY kessl service-key add "$name" --access "$access" > "$key_file.new"
code=$?
if [ "$code" = 0 ]; then mv "$key_file.new" "$key_file"; else rm -f "$key_file.new"; fi
echo "exit $code"
```

The command waits up to two minutes for the PIN. When no window shows, the server needed no PIN, and the service key comes at once.

Done: the exit code is `0`, and step 1 passes with the new key file.

- The exit code `5`: the server got no PIN. The owner canceled, typed a wrong PIN three times, or the server showed no prompt. Take it as a no: tell the owner that the task needs a service key, and stop the part of the task that needs the secret. The owner can make the service key in a terminal of their own: `kessl service-key add <name> --access <access> > <key file>`, after `umask 077`.
- The exit code `7`: no server answers, or the owner typed no PIN in two minutes. Tell the owner, and stop.
- The exit code `6`: this client is not paired with the server, as when the server runs on another machine, or the owner removed the client. Ask the owner to make the service key and to put it in your key file, and stop.
- The exit code `1` with "a service key already has this name": add a number to the name, such as `claude-code@laptop-2`, and ask again.

## 3. Read or store a secret

Give `kessl` your service key for each command from the key file, and pipe the secret from `kessl` to the command that needs it, or from the command that makes it to `kessl`. An entry is `<site>/<name>`. `kessl show` prints the secret alone, and `kessl add` and `kessl set` read it from the standard input.

```sh
KESSL_SERVICE_KEY="$(cat "$key_file")" kessl show example.com/alice | some-command --password-stdin
kessl gen | KESSL_SERVICE_KEY="$(cat "$key_file")" kessl add example.com/alice --username alice
```

Done: the exit code is `0`, and the secret went from one command to the next with no copy on the screen.

- The exit code `3`: the vault has no such entry. `kessl ls <site>`, with your service key, gives the names.
- The exit code `4`: more than one entry of the site has the name. The error lists their ids, and `<site>/<id>` picks one.
- The exit code `6`: the access of your service key does not give the command, or the owner removed the service key. To store with a `read` service key, go to step 2 for a `write` service key with a new name. Else go to step 1.
- The exit code `2`: the arguments are wrong, or the standard input had no secret. Fix the command.
- The exit code `7`: no server answers. Ask the owner to start the server of the vault, and stop.
- The exit code `1`: read the error and fix the command.
