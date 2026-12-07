//! Off-chain signer (feature `signer`), the Rust twin of the Quantum Kit's `wots` module. For tests and tools; never
//! compile it into a program.
//!
//! Keys are derived from a 32-byte secret seed under a **domain** label, so one seed used by two programs still
//! gives two unrelated sets of one-time keys:
//!
//!   pubSeed = keccak256(seed || "<domain>pubseed")
//!   leafKey = keccak256(seed || "<domain><tree>/<leaf>")    tree = "<epoch>" (kind 0), "g<epoch>" (kind 1)
//!   sk_i    = keccak256(leafKey || uint256(i))               i = 0..66
//!
//! The Leaf Vault's domain is [`VAULT_DOMAIN`] ("everleaf/leafvault/v1/"), fixed forever; the Quantum Kit derives the
//! same keys under it.
//!
//! ONE USE PER LEAF: a leaf that signs two different digests leaks enough to forge a third.

use std::format;
use std::string::{String, ToString};
use std::vec;
use std::vec::Vec;

use crate::hash::{adrs, keccak, tweak_hash, ADRS_CHAIN, ADRS_LEAF, ADRS_NODE};
use crate::params::{HEIGHT, LEAVES, LEN, N, PROOF_BYTES, W};
use crate::verify::digits;

/// The Leaf Vault's key-derivation domain (Solana and EVM vaults, Quantum Kit).
pub const VAULT_DOMAIN: &str = "everleaf/leafvault/v1/";

/// Tree kind 0 uses "<epoch>" in its labels; any other kind uses "g<epoch>" (the vault's guardian tree).
pub const KIND_MAIN: u8 = 0;

/// The public seed of a secret under a domain.
pub fn pub_seed_of(domain: &str, seed: &[u8; 32]) -> [u8; 32] {
    keccak(&[seed, format!("{domain}pubseed").as_bytes()])
}

pub fn leaf_label(domain: &str, kind: u8, epoch: u32, leaf: u32) -> String {
    let tree = if kind == KIND_MAIN { epoch.to_string() } else { format!("g{epoch}") };
    format!("{domain}{tree}/{leaf}")
}

/// The secret every chain of one leaf derives from.
pub fn leaf_key(domain: &str, seed: &[u8; 32], kind: u8, epoch: u32, leaf: u32) -> [u8; 32] {
    assert!(leaf < LEAVES, "leaf index out of range");
    keccak(&[seed, leaf_label(domain, kind, epoch, leaf).as_bytes()])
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

/// A tree of one-time keys: which secret, which domain, which tree (kind, epoch).
#[derive(Clone)]
pub struct TreeKey {
    pub domain: String,
    pub seed: [u8; 32],
    pub pub_seed: [u8; 32],
    pub kind: u8,
    pub epoch: u32,
}

impl TreeKey {
    /// A tree whose public seed comes from its own secret.
    pub fn new(domain: &str, seed: [u8; 32], kind: u8, epoch: u32) -> Self {
        Self { domain: domain.to_string(), seed, pub_seed: pub_seed_of(domain, &seed), kind, epoch }
    }

    /// A tree that hashes under another secret's public seed (the vault's guardian tree uses the vault's).
    pub fn with_pub_seed(domain: &str, seed: [u8; 32], pub_seed: [u8; 32], kind: u8, epoch: u32) -> Self {
        Self { domain: domain.to_string(), seed, pub_seed, kind, epoch }
    }

    /// The Merkle leaf of one one-time key (its compressed public key).
    pub fn leaf(&self, leaf: u32) -> [u8; 32] {
        let lk = leaf_key(&self.domain, &self.seed, self.kind, self.epoch, leaf);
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
        let lk = leaf_key(&self.domain, &self.seed, self.kind, self.epoch, leaf);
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

    /// Build the whole tree (4,096 leaves, about 4.1 million keccak calls), on all cores.
    pub fn build(&self) -> Tree {
        let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(32);
        let per = (LEAVES as usize).div_ceil(threads);
        let leaves: Vec<[u8; 32]> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..threads)
                .map(|t| {
                    let lo = (t * per) as u32;
                    let hi = ((t + 1) * per).min(LEAVES as usize) as u32;
                    s.spawn(move || (lo..hi).map(|i| self.leaf(i)).collect::<Vec<_>>())
                })
                .collect();
            handles.into_iter().flat_map(|h| h.join().expect("tree thread")).collect()
        });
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

    /// Signature followed by authentication path: the 2,528 bytes a verifier reads.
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
    use crate::verify::{leaf_from_sig, verify};
    use serde_json::Value;

    fn num(v: &Value) -> u64 {
        v.as_u64().unwrap_or_else(|| v.as_str().unwrap().parse().unwrap())
    }

    #[test]
    fn keys_and_signatures_match_the_reference_vectors() {
        let v: Value = serde_json::from_str(include_str!("../../../tests/vectors/reference-wots.json")).unwrap();
        let seed = hex32(v["seed"].as_str().unwrap());
        let vault_pub_seed = hex32(v["pubSeed"].as_str().unwrap());
        assert_eq!(pub_seed_of(VAULT_DOMAIN, &seed), vault_pub_seed);
        for c in v["cases"].as_array().unwrap() {
            let seed = hex32(c["seed"].as_str().unwrap());
            let (kind, epoch, leaf) = (num(&c["kind"]) as u8, num(&c["epoch"]) as u32, num(&c["leaf"]) as u32);
            assert_eq!(leaf_label(VAULT_DOMAIN, kind, epoch, leaf), c["label"].as_str().unwrap());
            assert_eq!(leaf_key(VAULT_DOMAIN, &seed, kind, epoch, leaf), hex32(c["leafKey"].as_str().unwrap()));
            let key = TreeKey::with_pub_seed(VAULT_DOMAIN, seed, vault_pub_seed, kind, epoch);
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
        let key = TreeKey::new(VAULT_DOMAIN, hex32(v["seed"].as_str().unwrap()), 0, 0);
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

    #[test]
    fn domains_give_unrelated_keys() {
        let seed = [3u8; 32];
        assert_ne!(pub_seed_of(VAULT_DOMAIN, &seed), pub_seed_of("everleaf/other/v1/", &seed));
        assert_ne!(leaf_key(VAULT_DOMAIN, &seed, 0, 0, 5), leaf_key("everleaf/other/v1/", &seed, 0, 0, 5));
    }
}
