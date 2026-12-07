//! # leaf-wots
//!
//! The Leaf Vault signature scheme: WOTS+ one-time signatures over keccak256 (n = 32, w = 16, 67 chains) under a
//! Merkle tree of 4,096 keys (height 12). Byte for byte the scheme of the EVM `LeafVerifier.sol` and the Everleaf
//! Quantum Kit (`@everleaf/quantum-kit`, `wots`), so a signature made by one verifies in all of them.
//!
//! - [`verify`]: `no_std` + `alloc`, for on-chain programs. On Solana, keccak256 is the `sol_keccak256` syscall.
//! - [`signer`] (feature `signer`, std): key derivation, tree growth and signing, for tests and tools. Never compile
//!   it into a program.
//!
//! Every key signs **once**. Two signatures by one leaf over different digests leak enough to forge a third; the
//! verifier cannot see that, so every program built on this crate must record which leaves were used.
//!
//! Beta, not audited.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "signer")]
extern crate std;

pub mod hash;
pub mod params;
pub mod verify;

#[cfg(feature = "signer")]
pub mod signer;

pub use params::*;
pub use verify::{digits, leaf_from_sig, root_from_path, verify, verify_steps};
