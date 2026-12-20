# The later file of an entry wins a copy

Of two files of one entry, a copy keeps the one with the later time inside. Superseded by [[0027-a-vault-has-one-server|ADR-0027]].

Two servers can keep one vault in two storages, and the command `kessl server copy` makes the two hold the same files. When both storages changed one entry, the copy keeps the file with the later time inside: `updated` of an entry, `deleted` of a delete mark, and a mark wins over an entry of the same time. We took the times that the files already hold, because the vault has one file for each entry and no index or log. We rejected a merge of the fields of two changes, version vectors, and a log of changes: each one adds a format of our own and a state beside the files.

The cost is that the clocks of the two servers decide. A change on a server whose clock is behind loses to an earlier change on the other server. A delete mark is never older than the entry it deletes, and an entry that takes the place of a mark is later than the mark, so a delete and a new entry on one server keep their order. The copy runs once and stops: it is a command, not a server that runs all the time.

The copy changes no list of recipients, and it stops when the two storages list other recipients. A list that it joined would give a slot back to a server key that `kessl server rotate` or `recover` replaced on one storage.

Superseded by [[0027-a-vault-has-one-server|ADR-0027]]: a vault has one server and one storage, so the command `kessl server copy`, the delete marks, and the rule of the clocks are gone. A delete removes the file of the entry.
