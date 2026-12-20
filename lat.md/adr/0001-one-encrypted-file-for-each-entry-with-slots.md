# One encrypted file for each entry, with slots

Each entry is one `age` file, sealed to several recipients, so any one key holder opens it without the others.

Each entry is one `age` file, encrypted once and sealed to several recipients, so any one key holder can open it without the others. We took the recipients of `age` as the slots, because they already do this with post-quantum keys. We rejected a separate key that wraps the entry keys, Shamir shares, GPG, and one database file: each one adds a format or a layer of our own.
