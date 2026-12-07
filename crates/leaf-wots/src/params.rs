//! Fixed parameters of the scheme. Changing any of them forks it.

/// Hash output size in bytes (keccak256, untruncated).
pub const N: usize = 32;
/// Winternitz parameter and its log2.
pub const W: usize = 16;
pub const LOG_W: usize = 4;
/// Message digits (256 / LOG_W), checksum digits, chains.
pub const LEN1: usize = 64;
pub const LEN2: usize = 3;
pub const LEN: usize = LEN1 + LEN2;
/// Merkle tree height and leaf count.
pub const HEIGHT: usize = 12;
pub const LEAVES: u32 = 1 << HEIGHT;

/// Signature (67 chain values) and authentication path (12 siblings), and the two together.
pub const SIG_BYTES: usize = LEN * N;
pub const PATH_BYTES: usize = HEIGHT * N;
pub const PROOF_BYTES: usize = SIG_BYTES + PATH_BYTES;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digits_cover_a_digest_and_its_checksum() {
        assert_eq!(LEN1 * LOG_W, 8 * N);
        // The largest checksum, LEN1 * (W - 1) = 960, needs three base-16 digits.
        let max_csum = LEN1 * (W - 1);
        assert!(max_csum < W.pow(LEN2 as u32));
        assert!(max_csum >= W.pow(LEN2 as u32 - 1));
        assert_eq!(LEN, 67);
    }

    #[test]
    fn sizes_match_the_evm_vault() {
        assert_eq!(SIG_BYTES, 2_144);
        assert_eq!(PATH_BYTES, 384);
        assert_eq!(PROOF_BYTES, 2_528);
        assert_eq!(LEAVES, 4_096);
    }
}
