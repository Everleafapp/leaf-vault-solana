//! Any bytes as a proof, digest, root, seed, kind, epoch and leaf: `verify` must return, never panic.
#![no_main]
use leaf_wots::verify;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 32 * 3 + 1 + 4 + 4 {
        return;
    }
    let (head, proof) = data.split_at(32 * 3 + 9);
    let digest: [u8; 32] = head[0..32].try_into().unwrap();
    let root: [u8; 32] = head[32..64].try_into().unwrap();
    let seed: [u8; 32] = head[64..96].try_into().unwrap();
    let kind = head[96];
    let epoch = u32::from_le_bytes(head[97..101].try_into().unwrap());
    let leaf = u32::from_le_bytes(head[101..105].try_into().unwrap());
    let _ = verify(proof, &digest, &root, &seed, kind, epoch, leaf);
});
