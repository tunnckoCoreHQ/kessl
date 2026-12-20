# Every setting comes from four places, and a secret is no setting

Every setting comes from its flag, its variable, the config file, then its default. No secret is a setting.

Each setting was a flag, a few also read a variable, and nothing read a file. So a service carried its settings in its command line, and each program found its folders with its own code. Now every setting of the three programs comes from its flag, then its variable `KESSL_<NAME>`, then the file `config.toml` in the folder of the vault, then its default. The crate `kessl-settings` holds the names and the order, so a server on Cloudflare Workers takes the same names from the variables of the Worker.

The file has flat keys, which are the names of the flags, so one name means one thing in every program. The flag `--token-file` of the client and of the bridge named two files, so it became `--client-token-file` and `--bridge-token-file`. The settings `vault` and `dir` find the file, so the file cannot give them. A key that is no setting stops the program, so a typing mistake does not pass in silence.

A secret is never a setting: the PIN and the tokens stay in their variables and their own files. So a config file that its owner shows or commits gives no secret. We rejected one table in the file for each program, because two programs could then disagree on the address of the same server, and the `env` feature of `clap`, because it knows no file and no other host.
