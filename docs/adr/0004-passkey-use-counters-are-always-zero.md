# Passkey use counters are always zero

A passkey can report how many times it was used, and a website can refuse a login when that number goes down. Two servers that sign for the same passkey would count apart. So every passkey always reports zero, which WebAuthn allows and which tells the website that there is no counter.
