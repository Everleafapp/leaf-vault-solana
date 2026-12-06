//! Instruction handlers.

use crate::error::VaultError;
use crate::instruction::VaultInstruction;
use crate::state::{vault_id, VaultState, VAULT_SEED, VAULT_SIZE};
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint::ProgramResult,
    program::invoke_signed,
    program_error::ProgramError,
    pubkey::Pubkey,
    sysvar::{rent::Rent, Sysvar},
};
use solana_system_interface::{instruction as system_instruction, program as system_program};

pub fn process(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    match VaultInstruction::unpack(data)? {
        VaultInstruction::Create { cluster, first_root, pub_seed } => {
            create(program_id, accounts, cluster, first_root, pub_seed)
        }
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

/// Create the vault PDA for (cluster, first_root, pub_seed). Anyone may call; the payer pays any rent shortfall.
/// The address may already hold lamports (deposits made before the vault existed).
fn create(program_id: &Pubkey, accounts: &[AccountInfo], cluster: [u8; 32], first_root: [u8; 32], pub_seed: [u8; 32]) -> ProgramResult {
    let it = &mut accounts.iter();
    let vault = next_account_info(it)?;
    let payer = next_account_info(it)?;
    let system = next_account_info(it)?;
    if !payer.is_signer || !payer.is_writable || !vault.is_writable {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if *system.key != system_program::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    if first_root == [0u8; 32] {
        return Err(VaultError::ZeroRoot.into());
    }
    let id = vault_id(&cluster, &first_root, &pub_seed);
    let (pda, bump) = Pubkey::find_program_address(&[VAULT_SEED, &id], program_id);
    if *vault.key != pda {
        return Err(VaultError::InvalidVault.into());
    }
    if vault.owner == program_id {
        return Err(VaultError::AlreadyInitialized.into());
    }
    create_pda(program_id, payer, vault, system, VAULT_SIZE, &[VAULT_SEED, &id, &[bump]])?;
    VaultState::new(bump, id, cluster, first_root, pub_seed).pack(&mut vault.try_borrow_mut_data()?)
}

/// Create a program-owned PDA of `size` bytes, coping with an address that already holds lamports (where
/// `create_account` would fail): top up to rent exemption, allocate, assign.
pub(crate) fn create_pda<'a>(
    program_id: &Pubkey,
    payer: &AccountInfo<'a>,
    target: &AccountInfo<'a>,
    system: &AccountInfo<'a>,
    size: usize,
    seeds: &[&[u8]],
) -> ProgramResult {
    let rent = Rent::get()?.minimum_balance(size);
    let have = target.lamports();
    if have == 0 {
        let ix = system_instruction::create_account(payer.key, target.key, rent, size as u64, program_id);
        return invoke_signed(&ix, &[payer.clone(), target.clone(), system.clone()], &[seeds]);
    }
    if *target.owner != system_program::ID || !target.data_is_empty() {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    if have < rent {
        let ix = system_instruction::transfer(payer.key, target.key, rent - have);
        solana_program::program::invoke(&ix, &[payer.clone(), target.clone(), system.clone()])?;
    }
    invoke_signed(&system_instruction::allocate(target.key, size as u64), &[target.clone(), system.clone()], &[seeds])?;
    invoke_signed(&system_instruction::assign(target.key, program_id), &[target.clone(), system.clone()], &[seeds])
}
