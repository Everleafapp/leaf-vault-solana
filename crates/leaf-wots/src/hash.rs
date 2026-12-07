//! The tweakable hash of the Leaf Vault scheme: H(pubSeed, adrs, data) = keccak256(pubSeed || adrs || data).
//!
//! adrs is one 32-byte big-endian word:
//!   type << 248 | kind << 240 | epoch << 208 | a << 176 | b << 160 | c << 144
//!     type 0  chain step   a = leaf, b = chain (0..66), c = step (0..14)
//!     type 1  leaf         a = leaf
//!     type 2  tree node    a = node index at its height, b = height (1..12)
//! Byte layout: [0] type, [1] kind, [2..6] epoch, [6..10] a, [10..12] b, [12..14] c, [14..32] zero.
//!
//! On-chain keccak256 is the `sol_keccak256` syscall; off-chain it is the sha3 crate (same function).

use alloc::vec::Vec;

pub const ADRS_CHAIN: u8 = 0;
pub const ADRS_LEAF: u8 = 1;
pub const ADRS_NODE: u8 = 2;

/// keccak256 over the concatenation of `parts` (the Ethereum variant, not SHA3-256).
#[inline(always)]
pub fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    solana_keccak_hasher::hashv(parts).to_bytes()
}

/// The 32-byte address word of one hash call.
pub fn adrs(kind_type: u8, kind: u8, epoch: u32, a: u32, b: u16, c: u16) -> [u8; 32] {
    let mut o = [0u8; 32];
    o[0] = kind_type;
    o[1] = kind;
    o[2..6].copy_from_slice(&epoch.to_be_bytes());
    o[6..10].copy_from_slice(&a.to_be_bytes());
    o[10..12].copy_from_slice(&b.to_be_bytes());
    o[12..14].copy_from_slice(&c.to_be_bytes());
    o
}

/// H(pubSeed, adrs, data...) = keccak256(pubSeed || adrs || data...).
pub fn tweak_hash(pub_seed: &[u8; 32], address: &[u8; 32], data: &[&[u8]]) -> [u8; 32] {
    let mut parts: [&[u8]; 4] = [pub_seed, address, &[], &[]];
    match data.len() {
        1 => {
            parts[2] = data[0];
            keccak(&parts[..3])
        }
        2 => {
            parts[2] = data[0];
            parts[3] = data[1];
            keccak(&parts)
        }
        _ => {
            let mut all: Vec<&[u8]> = Vec::with_capacity(2 + data.len());
            all.push(pub_seed);
            all.push(address);
            all.extend_from_slice(data);
            keccak(&all)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn hex32(s: &str) -> [u8; 32] {
        let v = hex::decode(s.trim_start_matches("0x")).unwrap();
        v.try_into().unwrap()
    }

    #[test]
    fn keccak_matches_the_reference_vectors() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/vectors/reference-wots.json")).unwrap();
        let cases = v["keccak"].as_array().unwrap();
        assert!(!cases.is_empty());
        for c in cases {
            let input = hex::decode(c["in"].as_str().unwrap().trim_start_matches("0x")).unwrap();
            assert_eq!(keccak(&[&input]), hex32(c["out"].as_str().unwrap()));
        }
    }

    #[test]
    fn keccak_of_parts_equals_keccak_of_concatenation() {
        let a = [1u8; 40];
        let b = [2u8; 7];
        let mut ab = alloc::vec::Vec::from(a);
        ab.extend_from_slice(&b);
        assert_eq!(keccak(&[&a, &b]), keccak(&[&ab]));
    }

    #[test]
    fn adrs_layout() {
        let a = adrs(2, 1, 0x0102_0304, 0x0a0b_0c0d, 0x1112, 0x2122);
        assert_eq!(&a[..14], &[2, 1, 1, 2, 3, 4, 0x0a, 0x0b, 0x0c, 0x0d, 0x11, 0x12, 0x21, 0x22]);
        assert!(a[14..].iter().all(|&x| x == 0));
    }

    #[test]
    fn tweak_hash_is_keccak_of_seed_adrs_data() {
        let seed = [7u8; 32];
        let ad = adrs(ADRS_CHAIN, 0, 0, 3, 4, 5);
        let x = [9u8; 32];
        let y = [8u8; 32];
        assert_eq!(tweak_hash(&seed, &ad, &[&x]), keccak(&[&seed, &ad, &x]));
        assert_eq!(tweak_hash(&seed, &ad, &[&x, &y]), keccak(&[&seed, &ad, &x, &y]));
        assert_eq!(tweak_hash(&seed, &ad, &[&x, &y, &x]), keccak(&[&seed, &ad, &x, &y, &x]));
    }
}
