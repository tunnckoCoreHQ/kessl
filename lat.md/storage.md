# Storage

The vault is a tree of `age` files in an `object_store` storage: a local folder, the memory, an S3 bucket, or R2 on a Worker. This page says why the layout is what it is, and how two writers share one storage.

## The layout

Each entry is one file, so a storage needs only get, put, list, and delete, and the recovery key opens any file with `age` alone.

```
vault/meta.age                       # the site key and the recipients
vault/<site hash>/<entry id>.age     # an entry, or its delete mark
service-keys/<service key id>.age    # the server key, for one service key
clients/<client id>.json             # a paired client, in plain JSON
```

- Each recipient of `meta.age` is one slot in every file. See [[0001-one-encrypted-file-for-each-entry-with-slots]].
- The site hash is a keyed HMAC of the site, so the storage shows no site name. Its key is in `meta.age`.
- An entry counts only at the path that its own site and id give. So whoever can write to the storage cannot move a file into the folder of another site.
- The files of the clients are plain, because a locked server holds no key and still needs its clients. See [[0020-every-client-pairs-with-its-server]].
- The storage code knows no kind. A kind is a variant of [[crates/kessl-core/src/vault/secret.rs#Secret]], and a new kind changes no storage code.

## Two writers

Two servers can write to one storage, and a command can write beside a server that runs. So the vault writes a file only when the storage still holds the file that it read.

The function [[crates/kessl-core/src/vault/layout.rs#write]] puts a new file with `PutMode::Create` and a changed file with `PutMode::Update`. A write that loses gives `Error::Changed` or `Error::Exists`, and its caller reads again and repeats. The code of a `hotp` entry does this, so two servers never give the code of one counter.

A storage must give both puts and a tag for each file. The crate `object_store` gives no `PutMode::Update` for a local folder, so `Folder` in [[crates/kessl-core/src/vault/storage.rs]] takes a lock of the operating system on the folder for each write. The tag of a local file is its inode, its time, and its size, so `Folder` gives each new file a later time than the file it replaces.

## The recipients

A new recipient gets its slots in two steps. The vault writes `meta.age` with the new list first, then every file again, so a server that runs needs no restart.

The vault looks at the tag of `meta.age` before and after each write of a file. When the tag changed, it writes its file again for the new list, so it leaves no file that the new recipient cannot open. A second run of the command finishes a run that stopped. See [[0010-each-server-has-its-own-server-key]].

## Delete marks

A delete leaves a mark with the time of the delete at the path of the entry. A copy from another storage then does not bring the entry back, and no mark is ever removed.

A mark is never older than the entry that it deletes, and an entry that takes the place of a mark is later than the mark, also when the clock of another server is ahead. So a delete and a new entry on one server keep their order in a copy.

## The file of a service key

The storage holds one file for each service key, with the server key in it, because a server on another host has no folder of its own to keep it. See [[0013-a-service-key-opens-the-vault-with-no-user-there]].

- The file has a slot for the service key and one for each recipient, so the service key alone opens it, and a server lists it.
- The id is a hash of the public text of the service key, so a request that holds only the service key finds its file.
- The file holds the server key of the server that made it. So a new server key makes every service key of that server useless, and a second server does not list it.
- The access is a rule of the HTTP API. A service key and a copy of the storage give the server key, whatever the access.

## The copy

A copy makes two storages of one vault hold the same files. Of two files at one path, the later time inside wins, because the vault has no index or log. See [[0016-the-later-file-of-an-entry-wins-a-copy]].

- A mark wins over an entry of the same time, and the bytes decide two entries of the same time, so both ways decide the same.
- The copy opens each file that differs and seals the winner again for the recipients of the storage that takes it.
- It changes no list of recipients, and it stops when the two lists differ. A list that it joined would give a slot back to a server key that `rotate` or `recover` replaced.
- It takes no service key, because a service key belongs to the server that made it.

## A new server key

A new server key takes the slot of the old one in every file, and the other slots stay. See [[0015-a-server-gets-a-new-server-key-in-the-slot-of-the-old-one]].

- The new server key is sealed before any file changes, so a short PIN or a key protection that fails leaves the vault as it was.
- The command prints the recipient of the new key before the vault changes. A run that stops halfway leaves every file open to the recovery key and to the other servers, and `recover --replace <recipient>` finishes it.
- The vault writes `meta.age` first, then writes again every file that the new key does not open, until it finds none. So a last write of the old server leaves no file behind.
- The new `server.key` goes beside the old one and takes its name, so the folder never holds half a file.
