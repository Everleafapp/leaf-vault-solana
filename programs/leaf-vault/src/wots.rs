//! WOTS+ verification under a Merkle tree, from the shared `leaf-wots` crate: exactly as the EVM LeafVerifier and
//! the Quantum Kit compute it. A wrong signature never errors: it yields a different root.

pub use leaf_wots::verify::*;
