//! Fixed parameters. The signature scheme's own (hash size, Winternitz parameter, chains, tree height) live in the
//! `leaf-wots` crate and are the EVM Leaf Vault's (LeafVerifier.sol) and the Everleaf Quantum Kit's, byte for byte;
//! the vault's own (reserved leaves, tree kinds, recovery delay) are here.

pub use leaf_wots::params::*;

/// The last 16 leaves of a main tree sign only management actions (regrow, guardian).
pub const RESERVED: u32 = 16;
pub const RESERVED_START: u32 = LEAVES - RESERVED;

/// Tree kinds: the vault's main tree and its optional guardian tree.
pub const KIND_MAIN: u8 = 0;
pub const KIND_GUARDIAN: u8 = 1;

/// How long a guardian's proposed root waits before anyone may install it.
pub const RECOVERY_DELAY_SECONDS: i64 = 7 * 24 * 60 * 60;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_leaves_are_the_last_sixteen() {
        assert_eq!(RESERVED_START, 4_080);
        assert_eq!(PROOF_BYTES, 2_528);
    }
}
