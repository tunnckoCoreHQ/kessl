# Settings

Every setting of the server, the bridge, and the CLI comes from its flag, its variable, the config file, then its default. This page says why one module owns that order, and what the folders of a Linux machine do with odd names.

## One order on every host

The module `settings` of `kessl-core` holds the names of the settings and the order of the places, so one name means one thing in every part. See [[0012-every-setting-comes-from-four-places-and-a-secret-is-no-setting]].

Its names and its order read no file and no variable, so a Worker takes the same names from its own variables. Only its file `machine.rs` reads the variables, the XDG folders, and the config file of a Linux machine, and it builds only for Unix. A secret is never a setting, so a config file that a user shows or commits gives no secret.

## Folders on a Linux machine

The vault name picks the folders, the socket, and the pairings. Each part checks it before it reads or makes a file.

- A vault name has lowercase letters, digits, `-`, and `_`, from 1 to 64 characters, because it becomes a part of each path.
- An XDG variable that is not set or is empty gives the folder under `$HOME`. Without `HOME` too, the part stops.
- The default storage is a URL that `Url::from_file_path` makes from the data folder, so a `#`, a `?`, or a `%` in a folder name stays a part of the path.
- A URL drops a `..` with the name before it, as text. So a `..` after a symbolic link gives another folder than the kernel gives.
