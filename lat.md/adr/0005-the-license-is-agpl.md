# The license is AGPL

kessl is under the AGPL 3.0, because it links `soft-fido2` for its passkey logic. Superseded by [[0026-only-the-code-on-soft-fido2-is-under-the-agpl|ADR-0026]].

kessl links `soft-fido2`, which is under the AGPL 3.0, for all of its passkey logic. So kessl is under the AGPL 3.0 too. A different license needs a different passkey library first.

Superseded by [[0026-only-the-code-on-soft-fido2-is-under-the-agpl|ADR-0026]]: only the crate `kessl-fido` links `soft-fido2` and is under the AGPL 3.0, and the other crates are under the Apache License 2.0.
