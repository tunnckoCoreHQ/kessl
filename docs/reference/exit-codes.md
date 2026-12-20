---
description: The exit codes of the CLI, and the error code that `--json` gives for each one.
---

# Exit codes

Each kind of failure of the CLI has its own exit code, so a script or an agent can act on it. With `--json`, the error on the standard error names the same failure in its field `error`.

| Exit code | Code in `--json` | When |
| --- | --- | --- |
| `0` | | The command did its work |
| `1` | The code of the server, such as `wrong_kind`, `invalid_secret`, `wrong_pin`, or `name_taken` | Every other failure |
| `2` | `usage` | The arguments or the standard input are not what the command takes |
| `3` | `not_found` | The vault holds no such entry, or the server has no such client or service key |
| `4` | `more_than_one` | More than one entry of the site, or more than one client, has the name. The error lists their ids, and `--json` has them in `ids`. |
| `5` | `locked` or `not_confirmed` | No PIN came: the server is locked and its prompt did not unlock it, or the user confirmed no new service key |
| `6` | `unauthorized` or `no_token` | The server refuses the client token or the service key for this request, or a client that reaches the server over the network is not paired |
| `7` | `not_reachable` | No server answers at the address, or the CLI has no runtime folder for the socket and no URL |
