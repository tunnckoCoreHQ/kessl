# An unlocked server answers without asking

A security key normally asks for a security key PIN or a touch on each login. While a kessl server is unlocked, it answers every request at once and reports that the user is present and verified, the way a password manager does. Unlocking is the one act of consent. A security key PIN on each login would add a second secret, and a passkey gives a different PRF output without user verification, so a website would see its PRF output change.

Two requests get no answer at all. See [ADR-0007](0007-a-security-key-that-nobody-touched-says-nothing.md).

The consent of one unlock ends after idle time. See [ADR-0009](0009-an-unlocked-server-locks-itself-after-idle-time.md).
