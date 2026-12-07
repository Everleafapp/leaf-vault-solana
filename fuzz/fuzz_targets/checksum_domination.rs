//! The WOTS checksum property: for two different digests, the second's digits never all sit at or above the
//! first's. If they did, a signature for the first could be pushed forward along each chain into a valid signature
//! for the second (the flaw of a WOTS without a checksum).
#![no_main]
use leaf_wots::{digits, LEN};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 64 {
        return;
    }
    let a: [u8; 32] = data[0..32].try_into().unwrap();
    let b: [u8; 32] = data[32..64].try_into().unwrap();
    if a == b {
        return;
    }
    let (da, db) = (digits(&a), digits(&b));
    let dominated = (0..LEN).all(|i| db[i] >= da[i]);
    assert!(!dominated, "digest b dominates digest a: a signature for a would yield one for b");
});
