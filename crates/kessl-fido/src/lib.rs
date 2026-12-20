//! The code of kessl that links `soft-fido2`: the passkey logic of the server, on
//! `soft-fido2-ctap`, and the loop of the bridge, on `soft-fido2-transport`. Each one is behind a
//! cargo feature of its own, `passkey` and `bridge`.
//!
//! `soft-fido2` is under the AGPL 3.0, so this crate is too, and so is every build that links it.
//! The other crates of kessl are under the Apache License 2.0.

// @lat: [[0026-only-the-code-on-soft-fido2-is-under-the-agpl]]

#[cfg(all(feature = "bridge", target_os = "linux"))]
pub mod bridge;
#[cfg(feature = "passkey")]
pub mod passkey;
