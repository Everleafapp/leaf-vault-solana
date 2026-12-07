//! The tweakable hash of the Leaf Vault scheme, from the shared `leaf-wots` crate: H(pubSeed, adrs, data) =
//! keccak256(pubSeed || adrs || data). On-chain keccak256 is the `sol_keccak256` syscall.

pub use leaf_wots::hash::*;
