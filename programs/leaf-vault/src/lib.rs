//! Leaf Vault for Solana: a program that holds SOL and SPL tokens and moves them only with a WOTS+ one-time
//! signature (keccak256, w = 16) under a Merkle tree of 4,096 keys. See docs/DESIGN.md.

pub mod digest;
pub mod error;
pub mod hash;
pub mod instruction;
pub mod params;
#[cfg(not(target_os = "solana"))]
pub mod signer;
pub mod state;
pub mod wots;

#[cfg(not(feature = "no-entrypoint"))]
mod entrypoint {
    use solana_program::{
        account_info::AccountInfo, entrypoint, entrypoint::ProgramResult, program_error::ProgramError, pubkey::Pubkey,
    };

    entrypoint!(process_instruction);

    fn process_instruction(_program_id: &Pubkey, _accounts: &[AccountInfo], _data: &[u8]) -> ProgramResult {
        Err(ProgramError::InvalidInstructionData)
    }
}
