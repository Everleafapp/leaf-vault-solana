//! Off-chain signer, the Rust twin of the Quantum Kit's `wots` module. Used by the tests and by tooling; never
//! compiled into the program. The labels are the Quantum Kit's and are fixed forever:
//!
//!   pubSeed = keccak256(seed || "everleaf/leafvault/v1/pubseed")
//!   leafKey = keccak256(seed || "everleaf/leafvault/v1/<tree>/<leaf>")    tree = "<epoch>" main, "g<epoch>" guardian
//!   sk_i    = keccak256(leafKey || uint256(i))                            i = 0..66
//!
//! ONE USE PER LEAF: a leaf that signs two different digests leaks enough to forge a third.

use crate::hash::{adrs, keccak, tweak_hash, ADRS_CHAIN, ADRS_LEAF, ADRS_NODE};
use crate::params::{HEIGHT, KIND_MAIN, LEAVES, LEN, N, PROOF_BYTES, W};
use crate::wots::digits;

pub const LABEL_PREFIX: &str = "everleaf/leafvault/v1/";

/// The vault's public seed.
pub fn pub_seed_of(seed: &[u8; 32]) -> [u8; 32] {
    keccak(&[seed, format!("{LABEL_PREFIX}pubseed").as_bytes()])
}

pub fn leaf_label(kind: u8, epoch: u32, leaf: u32) -> String {
    let tree = if kind == KIND_MAIN { epoch.to_string() } else { format!("g{epoch}") };
    format!("{LABEL_PREFIX}{tree}/{leaf}")
}

/// The secret every chain of one leaf derives from.
pub fn leaf_key(seed: &[u8; 32], kind: u8, epoch: u32, leaf: u32) -> [u8; 32] {
    assert!(leaf < LEAVES, "leaf index out of range");
    keccak(&[seed, leaf_label(kind, epoch, leaf).as_bytes()])
}

fn chain_secret(leaf_key: &[u8; 32], i: usize) -> [u8; 32] {
    let mut idx = [0u8; 32];
    idx[24..].copy_from_slice(&(i as u64).to_be_bytes());
    keccak(&[leaf_key, &idx])
}

/// Walk chain `i` of `leaf` from step `start` for `steps` steps.
#[allow(clippy::too_many_arguments)]
pub fn chain(
    x: [u8; 32],
    start: usize,
    steps: usize,
    pub_seed: &[u8; 32],
    kind: u8,
    epoch: u32,
    leaf: u32,
    i: usize,
) -> [u8; 32] {
    assert!(start + steps < W);
    let mut v = x;
    for s in start..start + steps {
        v = tweak_hash(pub_seed, &adrs(ADRS_CHAIN, kind, epoch, leaf, i as u16, s as u16), &[&v]);
    }
    v
}

/// A tree of one-time keys: which secret, which tree (kind, epoch).
#[derive(Clone)]
pub struct TreeKey {
    pub seed: [u8; 32],
    pub pub_seed: [u8; 32],
    pub kind: u8,
    pub epoch: u32,
}

impl TreeKey {
    /// A main tree: the public seed comes from its own secret.
    pub fn new(seed: [u8; 32], kind: u8, epoch: u32) -> Self {
        Self { seed, pub_seed: pub_seed_of(&seed), kind, epoch }
    }

    /// A tree that hashes under another secret's public seed: a guardian tree has its own secret but always uses
    /// the vault's public seed.
    pub fn with_pub_seed(seed: [u8; 32], pub_seed: [u8; 32], kind: u8, epoch: u32) -> Self {
        Self { seed, pub_seed, kind, epoch }
    }

    /// The Merkle leaf of one one-time key (its compressed public key).
    pub fn leaf(&self, leaf: u32) -> [u8; 32] {
        let lk = leaf_key(&self.seed, self.kind, self.epoch, leaf);
        let mut pks = Vec::with_capacity(LEN * N);
        for i in 0..LEN {
            pks.extend_from_slice(&chain(
                chain_secret(&lk, i),
                0,
                W - 1,
                &self.pub_seed,
                self.kind,
                self.epoch,
                leaf,
                i,
            ));
        }
        tweak_hash(&self.pub_seed, &adrs(ADRS_LEAF, self.kind, self.epoch, leaf, 0, 0), &[&pks])
    }

    /// Sign a digest with one leaf: 67 chain values, 2,144 bytes.
    pub fn sign(&self, leaf: u32, digest: &[u8; 32]) -> Vec<u8> {
        let lk = leaf_key(&self.seed, self.kind, self.epoch, leaf);
        let mut out = Vec::with_capacity(LEN * N);
        for (i, d) in digits(digest).iter().enumerate() {
            out.extend_from_slice(&chain(
                chain_secret(&lk, i),
                0,
                *d as usize,
                &self.pub_seed,
                self.kind,
                self.epoch,
                leaf,
                i,
            ));
        }
        out
    }

    /// Build the whole tree (4,096 leaves, about 4.1 million keccak calls).
    pub fn build(&self) -> Tree {
        let leaves: Vec<[u8; 32]> = (0..LEAVES).map(|i| self.leaf(i)).collect();
        Tree::from_leaves(self.clone(), leaves)
    }
}

/// A built tree: levels[0] = leaves, levels[12] = [root].
pub struct Tree {
    pub key: TreeKey,
    pub levels: Vec<Vec<[u8; 32]>>,
}

impl Tree {
    pub fn from_leaves(key: TreeKey, leaves: Vec<[u8; 32]>) -> Self {
        assert_eq!(leaves.len(), LEAVES as usize);
        let mut levels = vec![leaves];
        for h in 1..=HEIGHT {
            let prev = &levels[h - 1];
            let cur = (0..prev.len() / 2)
                .map(|j| {
                    let ad = adrs(ADRS_NODE, key.kind, key.epoch, j as u32, h as u16, 0);
                    tweak_hash(&key.pub_seed, &ad, &[&prev[2 * j], &prev[2 * j + 1]])
                })
                .collect();
            levels.push(cur);
        }
        Self { key, levels }
    }

    pub fn root(&self) -> [u8; 32] {
        self.levels[HEIGHT][0]
    }

    /// The 12 siblings from a leaf to the root, bottom first.
    pub fn auth_path(&self, leaf: u32) -> Vec<u8> {
        (0..HEIGHT).flat_map(|h| self.levels[h][((leaf >> h) ^ 1) as usize]).collect()
    }

    /// Signature followed by authentication path: the 2,528 bytes the program reads.
    pub fn prove(&self, leaf: u32, digest: &[u8; 32]) -> Vec<u8> {
        let mut p = self.key.sign(leaf, digest);
        p.extend(self.auth_path(leaf));
        debug_assert_eq!(p.len(), PROOF_BYTES);
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::tests::hex32;
    use crate::wots::{leaf_from_sig, verify};
    use serde_json::Value;

    fn num(v: &Value) -> u64 {
        v.as_u64().unwrap_or_else(|| v.as_str().unwrap().parse().unwrap())
    }

    #[test]
    fn keys_and_signatures_match_the_reference_vectors() {
        let v: Value = serde_json::from_str(include_str!("../../../tests/vectors/reference-wots.json")).unwrap();
        let seed = hex32(v["seed"].as_str().unwrap());
        let vault_pub_seed = hex32(v["pubSeed"].as_str().unwrap());
        assert_eq!(pub_seed_of(&seed), vault_pub_seed);
        for c in v["cases"].as_array().unwrap() {
            let seed = hex32(c["seed"].as_str().unwrap());
            let (kind, epoch, leaf) = (num(&c["kind"]) as u8, num(&c["epoch"]) as u32, num(&c["leaf"]) as u32);
            assert_eq!(leaf_label(kind, epoch, leaf), c["label"].as_str().unwrap());
            assert_eq!(leaf_key(&seed, kind, epoch, leaf), hex32(c["leafKey"].as_str().unwrap()));
            let key = TreeKey::with_pub_seed(seed, vault_pub_seed, kind, epoch);
            let digest = hex32(c["digest"].as_str().unwrap());
            let sig = key.sign(leaf, &digest);
            let want: Vec<u8> = c["sig"].as_array().unwrap().iter().flat_map(|w| hex32(w.as_str().unwrap())).collect();
            assert_eq!(sig, want);
            assert_eq!(key.leaf(leaf), hex32(c["leafHash"].as_str().unwrap()));
            assert_eq!(leaf_from_sig(&sig, &digest, &key.pub_seed, kind, epoch, leaf), key.leaf(leaf));
        }
    }

    #[test]
    fn a_full_tree_matches_the_reference_root_and_signs_verifiably() {
        let v: Value = serde_json::from_str(include_str!("../../../tests/vectors/reference-tree.json")).unwrap();
        let key = TreeKey::new(hex32(v["seed"].as_str().unwrap()), 0, 0);
        let tree = key.build();
        assert_eq!(tree.root(), hex32(v["root"].as_str().unwrap()));
        for (idx, path) in v["paths"].as_object().unwrap() {
            let i: u32 = idx.parse().unwrap();
            let want: Vec<u8> = path.as_array().unwrap().iter().flat_map(|w| hex32(w.as_str().unwrap())).collect();
            assert_eq!(tree.auth_path(i), want);
        }
        let digest = [0x5au8; 32];
        for leaf in [0, 1, 2047, 4079, 4080, 4095] {
            let proof = tree.prove(leaf, &digest);
            assert!(verify(&proof, &digest, &tree.root(), &key.pub_seed, 0, 0, leaf));
        }
    }
}
