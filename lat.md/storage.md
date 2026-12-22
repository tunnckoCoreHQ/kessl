# Storage

The vault is a tree of `age` files in an `object_store` storage: a local folder, the memory, an S3 bucket, or R2 on a Worker. This page says why the layout is what it is, and how a command writes beside the server.

## The layout

Each entry is one file, so a storage needs only get, put, list, and delete, and the recovery key opens any file with `age` alone.

```
vault/meta.age                       # the site key and the two recipients
vault/<site hash>/<entry id>.age     # an entry
service-keys/<service key id>.age    # the server key, for one service key
clients/<client id>.json             # a paired client, in plain JSON
```

- Every file has two slots: one for the server key and one for the recovery key. The file `meta.age` names the recipient of each. See [[0001-one-encrypted-file-for-each-entry-with-slots]] and [[0027-a-vault-has-one-server]].
- The site hash is a keyed HMAC of the site, so the storage shows no site name. Its key is in `meta.age`.
- A new entry of every kind has an id of 32 bytes, because that is the length of the credential id of a passkey that the vault makes. So the file name of a new entry shows no kind. An entry with an id of 16 bytes, from before this rule, keeps it, and its file name shows that it is no such passkey. The files have no padding, so the size of a file still hints at the kind.
- An entry counts only at the path that its own site and id give. So whoever can write to the storage cannot move a file into the folder of another site.
- A delete removes the file of the entry. The vault keeps no mark of it, because no other storage of the vault exists to bring the file back.
- The files of the clients are in the storage and plain, because a Worker has no folder of its own, and a locked server holds no key and still needs its clients. See [[0020-every-client-pairs-with-its-server]].
- The storage code knows no kind. A kind is a variant of [[crates/kessl-core/src/vault/secret.rs#Secret]], and a new kind changes no storage code.

## Two writers

The server answers one request at a time, but a command can write beside a server that runs. So the vault writes a file only when the storage still holds the file that it read.

Such a command is `rotate` or `recover` when the user did not stop the server first, or two of them at once. A vault has one server, so no other server writes to its storage. See [[0027-a-vault-has-one-server]].

The function [[crates/kessl-core/src/vault/layout.rs#write]] puts a new file with `PutMode::Create` and a changed file with `PutMode::Update`. A write that loses gives `Error::Changed` or `Error::Exists`, and its caller reads again and repeats. The code of a `hotp` entry does this, so a write beside the server never gives the code of one counter twice.

A storage must give both puts and a tag for each file. The crate `object_store` gives no `PutMode::Update` for a local folder, so `Folder` in [[crates/kessl-core/src/vault/storage.rs]] takes a lock of the operating system on the folder for each write. The tag of a local file is its inode, its time, and its size, so `Folder` gives each new file a later time than the file it replaces.

A delete removes the file, so `Folder` takes the lock for each delete too. Else a delete could fall between the look of a write at the tag and its put, and the write would bring the deleted entry back.

The oracle [[crates/kessl-core/tests/entries_oracle.rs]] holds these rules with two writers on one storage, on the memory of the process and on a local folder, and the codes of the `totp` and `hotp` entries against RFC 4226 and RFC 6238.

## The slots

The vault reads the two recipients from `meta.age` and seals each file for both. It looks at the tag of `meta.age` before each write and each delete, so a server whose key lost its slot changes no file.

A new server key from `rotate` or `recover` writes a new `meta.age`, and the server key of a server that still runs then opens it no more. That server gets `Error::NoSlot` for each write and each delete. A read of a file that its key does not open gets `Error::NoSlot` too. A storage that gives no tag makes the vault read `meta.age` again each time.

The look does not close every gap. A write that looked before the new `meta.age` and lands after the last pass of the command stays sealed to the old server key and the recovery key. So `rotate` and `recover` ask the user to stop the server first, and a second run of `recover` seals such a file again.

## The file of a service key

The storage holds one file for each service key, with the server key in it, because a Worker has no folder of its own to keep it. See [[0013-a-service-key-opens-the-vault-with-no-user-there]].

- The file has a slot for the service key and one for each recipient of the vault, so the service key alone opens it, and the server lists it.
- The id is a hash of the public text of the service key, so a request that holds only the service key finds its file.
- The file holds the server key that made it. So a new server key makes every service key useless.
- The access is a rule of the HTTP API. A service key and a copy of the storage give the server key, whatever the access.

## The files of the clients

The module `vault` owns `clients/` as it owns `vault/` and `service-keys/`, so the layout of a vault has one owner. See [[0023-one-core-crate-holds-the-vault-the-settings-and-the-client#The paired clients]].

A pairing writes its file only while the storage still holds the file that it read, as [[storage#Two writers]] says. So one pairing code pairs one client, and a client that `kessl server clients` removed at the same moment stays removed.

## A new server key

A new server key takes the slot of the old one in every file, and the slot of the recovery key stays. See [[0015-a-server-gets-a-new-server-key-in-the-slot-of-the-old-one]].

- The new server key is sealed before any file changes, so a short PIN or a key protection that fails leaves the vault as it was.
- A key that opens `meta.age` is the server key or the recovery key, because a vault has no third slot. So either one may replace the server key, and no check names which one it is. The recovery key itself is never the new server key, because it stays offline.
- The vault writes `meta.age` first, then writes again every file that the new key does not open, until it finds none. So a last write of the old server leaves no file behind.
- A run that stops halfway leaves every file open to the recovery key, and `meta.age` names the new server key of that run. A second run of `recover` replaces it and finishes the work.
- The new `server.key` goes beside the old one and takes its name, so the folder never holds half a file.

The oracle [[crates/kessl-core/tests/slots_oracle.rs]] holds these rules, with runs that stop after any number of writes and a run of `recover` after each, and with a last write of the old server that lands while a run writes files.
