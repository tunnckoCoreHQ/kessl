# Passkey use counters are always zero

Every passkey reports a use counter of zero, because two servers that sign for it would count apart. Superseded in part by [[0027-a-vault-has-one-server|ADR-0027]].

A passkey can report how many times it was used, and a website can refuse a login when that number goes down. Two servers that sign for the same passkey would count apart. So every passkey always reports zero, which WebAuthn allows and which tells the website that there is no counter.

Superseded in part by [[0027-a-vault-has-one-server|ADR-0027]]: no second server signs, and the counter stays zero for another reason. The vault is plain files that the user copies and restores, so a copy from before some logins would make a counter go down, which a website can take for a cloned security key.
