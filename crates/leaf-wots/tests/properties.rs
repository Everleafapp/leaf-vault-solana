//! Property tests of the verifier (the fuzz/ targets run the same properties for longer).
#![cfg(feature = "signer")]

use std::sync::OnceLock;

use leaf_wots::signer::{Tree, TreeKey};
use leaf_wots::{digits, verify, verify_steps, LEAVES, LEN, LEN1, PROOF_BYTES, W};
use proptest::prelude::*;

fn tree() -> &'static Tree {
    static T: OnceLock<Tree> = OnceLock::new();
    T.get_or_init(|| TreeKey::new("everleaf/proptest/v1/", [9u8; 32], 0, 1).build())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2_000, ..ProptestConfig::default() })]

    /// The checksum makes digit vectors incomparable: no other digest has every digit at or above this one's.
    #[test]
    fn no_digest_dominates_another(a in any::<[u8; 32]>(), b in any::<[u8; 32]>()) {
        prop_assume!(a != b);
        let (da, db) = (digits(&a), digits(&b));
        prop_assert!(!(0..LEN).all(|i| db[i] >= da[i]));
    }

    /// Raising one message digit always lowers some checksum digit.
    #[test]
    fn raising_a_digit_lowers_the_checksum(a in any::<[u8; 32]>(), pos in 0usize..LEN1, r in any::<u8>()) {
        let da = digits(&a);
        let room = (W - 1) as u8 - da[pos];
        prop_assume!(room > 0);
        let by = 1 + r % room;
        let mut b = a;
        let shift = if pos % 2 == 0 { 4 } else { 0 };
        b[pos / 2] = b[pos / 2].wrapping_add(by << shift);
        let db = digits(&b);
        prop_assert_eq!(db[pos], da[pos] + by);
        prop_assert!((LEN1..LEN).any(|i| db[i] < da[i]));
    }

    #[test]
    fn steps_are_bounded(a in any::<[u8; 32]>()) {
        let s = verify_steps(&a);
        prop_assert!((45..=990).contains(&s));
    }

    /// Any bytes: never panics, never verifies against a real root.
    #[test]
    fn random_proofs_fail(proof in proptest::collection::vec(any::<u8>(), 0..3000), d in any::<[u8; 32]>(), leaf in any::<u32>()) {
        let t = tree();
        prop_assert!(!verify(&proof, &d, &t.root(), &t.key.pub_seed, t.key.kind, t.key.epoch, leaf));
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    /// A valid signature verifies; flipping any one byte of it, or changing the digest or leaf, does not.
    #[test]
    fn valid_proofs_verify_and_tampered_fail(leaf in 0u32..LEAVES, d in any::<[u8; 32]>(), at in 0usize..PROOF_BYTES, x in 1u8..=255, other in 0u32..LEAVES) {
        let t = tree();
        let (root, seed, k, e) = (t.root(), t.key.pub_seed, t.key.kind, t.key.epoch);
        let proof = t.prove(leaf, &d);
        prop_assert!(verify(&proof, &d, &root, &seed, k, e, leaf));
        let mut p = proof.clone();
        p[at] ^= x;
        prop_assert!(!verify(&p, &d, &root, &seed, k, e, leaf));
        let mut d2 = d;
        d2[at % 32] ^= x;
        prop_assert!(!verify(&proof, &d2, &root, &seed, k, e, leaf));
        if other != leaf {
            prop_assert!(!verify(&proof, &d, &root, &seed, k, e, other));
        }
        prop_assert!(!verify(&proof, &d, &root, &seed, k ^ 1, e, leaf));
        prop_assert!(!verify(&proof, &d, &root, &seed, k, e + 1, leaf));
    }
}
