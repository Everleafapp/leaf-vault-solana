//! WOTS+ verification under a Merkle tree, exactly as the EVM LeafVerifier and the Quantum Kit compute it.
//!
//! A signature is checked by finishing each of the 67 chains from its signed position to step 15, compressing the
//! ends into a leaf, and hashing the leaf up its 12-node authentication path. The caller compares the result with the
//! root it stores. A wrong signature never errors: it simply yields a different root.

use alloc::vec;

use crate::hash::{adrs, keccak, ADRS_CHAIN, ADRS_LEAF, ADRS_NODE};
use crate::params::{HEIGHT, LEAVES, LEN, LEN1, LEN2, LOG_W, N, PATH_BYTES, PROOF_BYTES, SIG_BYTES, W};

/// The 67 base-16 digits a digest is signed as: 64 message digits (high nibble first), then the 3 digits of the
/// checksum sum(15 - digit), most significant first.
pub fn digits(digest: &[u8; 32]) -> [u8; LEN] {
    let mut d = [0u8; LEN];
    let mut csum: u32 = 0;
    for (i, byte) in digest.iter().enumerate() {
        d[2 * i] = byte >> 4;
        d[2 * i + 1] = byte & 0x0f;
    }
    for x in d.iter().take(LEN1) {
        csum += (W - 1) as u32 - *x as u32;
    }
    for j in 0..LEN2 {
        d[LEN1 + j] = ((csum >> (LOG_W * (LEN2 - 1 - j))) & 0x0f) as u8;
    }
    d
}

/// Total chain steps a verifier runs for `digest`: sum(15 - digit) over all 67 digits.
pub fn verify_steps(digest: &[u8; 32]) -> u32 {
    digits(digest).iter().map(|&x| (W - 1) as u32 - x as u32).sum()
}

/// The leaf a signature recovers for `digest`. Equal to the signer's leaf only if the signature is valid.
/// `sig` is 67 x 32 bytes, each chain value at the position of its digit.
///
/// Panics if `sig` is not exactly SIG_BYTES long; [`verify`] checks the length first.
pub fn leaf_from_sig(sig: &[u8], digest: &[u8; 32], pub_seed: &[u8; 32], kind: u8, epoch: u32, leaf: u32) -> [u8; 32] {
    assert_eq!(sig.len(), SIG_BYTES);
    let d = digits(digest);
    // One heap buffer: pubSeed | leaf adrs | pk_0 .. pk_66 (2,208 bytes), hashed once at the end.
    let mut leaf_input = vec![0u8; 2 * N + SIG_BYTES];
    leaf_input[..N].copy_from_slice(pub_seed);
    leaf_input[N..2 * N].copy_from_slice(&adrs(ADRS_LEAF, kind, epoch, leaf, 0, 0));
    // Chain step input: pubSeed | adrs | x.
    let mut step = [0u8; 3 * N];
    step[..N].copy_from_slice(pub_seed);
    for i in 0..LEN {
        let mut x: [u8; 32] = sig[N * i..N * (i + 1)].try_into().unwrap();
        step[N..2 * N].copy_from_slice(&adrs(ADRS_CHAIN, kind, epoch, leaf, i as u16, 0));
        for s in d[i] as usize..W - 1 {
            step[N + 12] = (s >> 8) as u8;
            step[N + 13] = s as u8;
            step[2 * N..].copy_from_slice(&x);
            x = keccak(&[&step]);
        }
        leaf_input[2 * N + N * i..2 * N + N * (i + 1)].copy_from_slice(&x);
    }
    keccak(&[&leaf_input])
}

/// The root a leaf hashes to through its authentication path (path[h] = the sibling at height h, bottom first).
pub fn root_from_path(
    leaf_hash: &[u8; 32],
    leaf: u32,
    path: &[u8],
    pub_seed: &[u8; 32],
    kind: u8,
    epoch: u32,
) -> [u8; 32] {
    // Panics on a wrong length; [`verify`] checks it first.
    assert_eq!(path.len(), PATH_BYTES);
    let mut node = *leaf_hash;
    for h in 0..HEIGHT {
        let sib = &path[N * h..N * (h + 1)];
        let up = (h + 1) as u16;
        let ad = adrs(ADRS_NODE, kind, epoch, leaf >> (h + 1), up, 0);
        node = if (leaf >> h) & 1 == 0 {
            keccak(&[pub_seed, &ad, &node, sib])
        } else {
            keccak(&[pub_seed, &ad, sib, &node])
        };
    }
    node
}

/// True if `proof` (signature followed by its authentication path) signs `digest` with leaf `leaf` of the tree
/// (kind, epoch) whose root is `root`.
pub fn verify(
    proof: &[u8],
    digest: &[u8; 32],
    root: &[u8; 32],
    pub_seed: &[u8; 32],
    kind: u8,
    epoch: u32,
    leaf: u32,
) -> bool {
    if leaf >= LEAVES || proof.len() != PROOF_BYTES {
        return false;
    }
    let leaf_hash = leaf_from_sig(&proof[..SIG_BYTES], digest, pub_seed, kind, epoch, leaf);
    root_from_path(&leaf_hash, leaf, &proof[SIG_BYTES..], pub_seed, kind, epoch) == *root
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::tests::hex32;
    use alloc::vec::Vec;
    use serde_json::Value;

    fn words(v: &Value) -> Vec<u8> {
        v.as_array().unwrap().iter().flat_map(|w| hex32(w.as_str().unwrap())).collect()
    }
    fn num(v: &Value) -> u64 {
        v.as_u64().unwrap_or_else(|| v.as_str().unwrap().parse().unwrap())
    }

    #[test]
    fn digits_of_zero_and_ones() {
        let z = digits(&[0u8; 32]);
        assert!(z[..64].iter().all(|&x| x == 0));
        // checksum 64 * 15 = 960 = 0x3c0
        assert_eq!(&z[64..], &[3, 12, 0]);
        let f = digits(&[0xffu8; 32]);
        assert_eq!(&f[64..], &[0, 0, 0]);
        assert_eq!(verify_steps(&[0u8; 32]), 64 * 15 + 12 + 3 + 15);
        assert_eq!(verify_steps(&[0xffu8; 32]), 45);
    }

    #[test]
    fn digits_match_the_reference_vectors() {
        let v: Value = serde_json::from_str(include_str!("../../../tests/vectors/reference-wots.json")).unwrap();
        for c in v["cases"].as_array().unwrap() {
            let want: Vec<u8> = c["digits"].as_array().unwrap().iter().map(|x| num(x) as u8).collect();
            assert_eq!(digits(&hex32(c["digest"].as_str().unwrap())).to_vec(), want);
        }
    }

    #[test]
    fn reference_signatures_recover_their_leaves() {
        let v: Value = serde_json::from_str(include_str!("../../../tests/vectors/reference-wots.json")).unwrap();
        let seed = hex32(v["pubSeed"].as_str().unwrap());
        let cases = v["cases"].as_array().unwrap();
        assert!(cases.len() >= 5);
        for c in cases {
            let leaf = leaf_from_sig(
                &words(&c["sig"]),
                &hex32(c["digest"].as_str().unwrap()),
                &seed,
                num(&c["kind"]) as u8,
                num(&c["epoch"]) as u32,
                num(&c["leaf"]) as u32,
            );
            assert_eq!(leaf, hex32(c["leafHash"].as_str().unwrap()));
        }
    }

    #[test]
    fn reference_tree_paths_reach_the_root() {
        let v: Value = serde_json::from_str(include_str!("../../../tests/vectors/reference-tree.json")).unwrap();
        let seed = hex32(v["pubSeed"].as_str().unwrap());
        let root = hex32(v["root"].as_str().unwrap());
        for (idx, path) in v["paths"].as_object().unwrap() {
            let i: u32 = idx.parse().unwrap();
            let leaf = hex32(v["leaves"][idx].as_str().unwrap());
            assert_eq!(root_from_path(&leaf, i, &words(path), &seed, 0, 0), root, "leaf {i}");
        }
    }

    #[test]
    fn quantum_kit_signatures_verify() {
        let v: Value = serde_json::from_str(include_str!("../../../tests/vectors/quantum-kit-wots.json")).unwrap();
        let seed = hex32(v["pubSeed"].as_str().unwrap());
        let mut n = 0;
        for t in v["trees"].as_array().unwrap() {
            let (kind, epoch) = (num(&t["kind"]) as u8, num(&t["epoch"]) as u32);
            let root = hex32(t["root"].as_str().unwrap());
            for s in t["signatures"].as_array().unwrap() {
                let leaf = num(&s["leafIndex"]) as u32;
                let digest = hex32(s["digest"].as_str().unwrap());
                let mut proof = words(&s["sig"]);
                proof.extend(words(&s["authPath"]));
                assert!(verify(&proof, &digest, &root, &seed, kind, epoch, leaf), "kit sig leaf {leaf}");
                // The same signature fails for another digest, leaf, tree kind or epoch.
                let mut other = digest;
                other[31] ^= 1;
                assert!(!verify(&proof, &other, &root, &seed, kind, epoch, leaf));
                assert!(!verify(&proof, &digest, &root, &seed, kind, epoch, leaf ^ 1));
                assert!(!verify(&proof, &digest, &root, &seed, kind ^ 1, epoch, leaf));
                assert!(!verify(&proof, &digest, &root, &seed, kind, epoch + 1, leaf));
                // One flipped bit anywhere in the signature or path fails.
                for pos in [0usize, 1000, SIG_BYTES - 1, SIG_BYTES, PROOF_BYTES - 1] {
                    let mut bad = proof.clone();
                    bad[pos] ^= 0x80;
                    assert!(!verify(&bad, &digest, &root, &seed, kind, epoch, leaf));
                }
                n += 1;
            }
        }
        assert!(n >= 10);
    }

    #[test]
    fn out_of_range_leaf_and_short_proof_are_rejected() {
        let p = vec![0u8; PROOF_BYTES];
        assert!(!verify(&p, &[0; 32], &[0; 32], &[0; 32], 0, 0, LEAVES));
        assert!(!verify(&p[1..], &[0; 32], &[0; 32], &[0; 32], 0, 0, 0));
    }
}
