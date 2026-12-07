//! Start from valid signatures and change anything (proof bytes, digest, leaf, kind, epoch, seed): every changed
//! input must fail. A pass would be a forgery the verifier accepts.
#![no_main]
use std::sync::OnceLock;

use leaf_wots::signer::{Tree, TreeKey};
use leaf_wots::{verify, PROOF_BYTES};
use libfuzzer_sys::fuzz_target;

struct Fixture {
    tree: Tree,
    proofs: Vec<(u32, [u8; 32], Vec<u8>)>,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let tree = TreeKey::new("everleaf/fuzz/v1/", [42u8; 32], 0, 3).build();
        let proofs = [0u32, 1, 2048, 4095]
            .iter()
            .enumerate()
            .map(|(i, &leaf)| {
                let digest = [i as u8 * 37 + 1; 32];
                (leaf, digest, tree.prove(leaf, &digest))
            })
            .collect();
        Fixture { tree, proofs }
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 {
        return;
    }
    let f = fixture();
    let (leaf, digest, proof) = &f.proofs[data[0] as usize % f.proofs.len()];
    let root = f.tree.root();
    let seed = f.tree.key.pub_seed;
    let (kind, epoch) = (f.tree.key.kind, f.tree.key.epoch);
    assert!(verify(proof, digest, &root, &seed, kind, epoch, *leaf));

    let mut p = proof.clone();
    let mut d = *digest;
    let mut l = *leaf;
    let mut k = kind;
    let mut e = epoch;
    let mut s = seed;
    // Each 4-byte group after the selector is one edit: (target, position hi, position lo, xor value).
    for edit in data[1..].chunks_exact(4) {
        let pos = u16::from_be_bytes([edit[1], edit[2]]) as usize;
        let x = edit[3];
        match edit[0] % 6 {
            0 => p[pos % PROOF_BYTES] ^= x,
            1 => d[pos % 32] ^= x,
            2 => l ^= x as u32 & 0x0fff,
            3 => k ^= x,
            4 => e ^= x as u32,
            _ => s[pos % 32] ^= x,
        }
    }
    let changed = p != *proof || d != *digest || l != *leaf || k != kind || e != epoch || s != seed;
    if changed {
        assert!(!verify(&p, &d, &root, &s, k, e, l), "a changed input verified");
    }
});
