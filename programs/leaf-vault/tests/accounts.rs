//! Account checks: signers, owners and addresses the program must refuse.
mod common;

use common::*;
use leaf_vault::error::VaultError;
use solana_address::Address;
use solana_instruction::error::InstructionError;
use solana_instruction::AccountMeta;
use solana_keypair::Keypair;
use solana_signer::Signer;

const SOL: u64 = 1_000_000_000;

#[test]
fn the_relayer_must_sign() {
    let mut env = Env::new();
    let owner = Owner::new(80);
    let v = env.create_vault(&owner, 3 * SOL);
    let to = Address::new_unique();
    let mut ix = env.withdraw_ix(&owner, &v, 0, &to, SOL);
    // Another account in the relayer slot that does not sign; the payer still pays the fee.
    ix.accounts[1] = AccountMeta::new(Address::new_unique(), false);
    assert_eq!(ix_error(&env.send(&[ix])), Some(InstructionError::MissingRequiredSignature));
    assert_eq!(env.state(&v).next_leaf, 0);
}

#[test]
fn a_fake_vault_owned_by_another_program_is_refused() {
    let mut env = Env::new();
    let owner = Owner::new(81);
    let v = env.create_vault(&owner, 3 * SOL);
    // Copy the real vault's bytes into an account the program does not own.
    let mut fake = env.svm.get_account(&v).unwrap();
    fake.owner = Address::new_unique();
    let f = Address::new_unique();
    env.svm.set_account(f, fake).unwrap();
    let mut ix = env.withdraw_ix(&owner, &v, 0, &Address::new_unique(), SOL);
    ix.accounts[0] = AccountMeta::new(f, false);
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::InvalidVault as u32));
    assert_eq!(custom(&env.send(&[env.execute_recovery_ix(&f)])), Some(VaultError::InvalidVault as u32));
}

#[test]
fn a_vault_copy_at_another_address_is_refused() {
    let mut env = Env::new();
    let owner = Owner::new(82);
    let v = env.create_vault(&owner, 3 * SOL);
    // Program-owned bytes at an address that is not the vault's PDA.
    let copy = env.svm.get_account(&v).unwrap();
    let f = Address::new_unique();
    env.svm.set_account(f, copy).unwrap();
    let mut ix = env.withdraw_ix(&owner, &v, 0, &Address::new_unique(), SOL);
    ix.accounts[0] = AccountMeta::new(f, false);
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::InvalidVault as u32));
}

#[test]
fn staging_needs_the_relayers_signature() {
    let mut env = Env::new();
    let owner = Owner::new(83);
    let v = env.create_vault(&owner, SOL);
    let other = Keypair::new();
    let mut ix = env.stage_ixs(&v, &other.pubkey(), &[1u8; 2_528], 900).remove(0);
    ix.accounts[1] = AccountMeta::new(other.pubkey(), false);
    assert_eq!(ix_error(&env.send(&[ix])), Some(InstructionError::MissingRequiredSignature));
}

#[test]
fn unknown_instructions_are_refused() {
    let mut env = Env::new();
    let owner = Owner::new(84);
    let v = env.create_vault(&owner, SOL);
    let mut ix = env.execute_recovery_ix(&v);
    ix.data = vec![42];
    assert_eq!(ix_error(&env.send(&[ix])), Some(InstructionError::InvalidInstructionData));
}
