//! The library of the binary `kessl`: the loop of the bridge. The command `kessl bridge` runs
//! it on `/dev/uhid`, and the tests of the bridge and of the server run it on a device in memory.

#[cfg(all(feature = "bridge", target_os = "linux"))]
pub mod bridge;
