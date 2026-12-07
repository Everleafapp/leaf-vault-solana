//! Off-chain signer for the tests and tools, from the shared `leaf-wots` crate under the vault's key domain
//! ("everleaf/leafvault/v1/", fixed forever). Never compiled into the program.
//!
//!   pubSeed = keccak256(seed || "everleaf/leafvault/v1/pubseed")
//!   leafKey = keccak256(seed || "everleaf/leafvault/v1/<tree>/<leaf>")    tree = "<epoch>" main, "g<epoch>" guardian
//!   sk_i    = keccak256(leafKey || uint256(i))                            i = 0..66
//!
//! ONE USE PER LEAF: a leaf that signs two different digests leaks enough to forge a third.

pub use leaf_wots::signer::{chain, Tree, VAULT_DOMAIN};

pub const LABEL_PREFIX: &str = VAULT_DOMAIN;

/// The vault's public seed.
pub fn pub_seed_of(seed: &[u8; 32]) -> [u8; 32] {
    leaf_wots::signer::pub_seed_of(VAULT_DOMAIN, seed)
}

pub fn leaf_label(kind: u8, epoch: u32, leaf: u32) -> String {
    leaf_wots::signer::leaf_label(VAULT_DOMAIN, kind, epoch, leaf)
}

/// The secret every chain of one leaf derives from.
pub fn leaf_key(seed: &[u8; 32], kind: u8, epoch: u32, leaf: u32) -> [u8; 32] {
    leaf_wots::signer::leaf_key(VAULT_DOMAIN, seed, kind, epoch, leaf)
}

/// A tree of one-time keys under the vault's domain.
pub type TreeKey = leaf_wots::signer::TreeKey;

/// A main tree: the public seed comes from its own secret.
pub fn tree_key(seed: [u8; 32], kind: u8, epoch: u32) -> TreeKey {
    TreeKey::new(VAULT_DOMAIN, seed, kind, epoch)
}

/// A tree hashing under the vault's public seed (the guardian tree).
pub fn tree_key_with_pub_seed(seed: [u8; 32], pub_seed: [u8; 32], kind: u8, epoch: u32) -> TreeKey {
    TreeKey::with_pub_seed(VAULT_DOMAIN, seed, pub_seed, kind, epoch)
}
