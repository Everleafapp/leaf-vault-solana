mod common;

use common::*;
use leaf_vault::error::VaultError;
use leaf_vault::state::VAULT_SIZE;
use solana_instruction::AccountMeta;

#[test]
fn create_initialises_the_vault() {
    let mut env = Env::new();
    let owner = Owner::new(1);
    let v = env.create_vault(&owner, 0);
    let s = env.state(&v);
    assert_eq!(s.root, owner.main(0).root());
    assert_eq!(s.pub_seed, owner.pub_seed());
    assert_eq!(s.cluster, CLUSTER);
    assert_eq!((s.epoch, s.next_leaf, s.next_reserved, s.guardian_epoch), (0, 0, 4080, 0));
    assert_eq!(s.guardian_root, [0; 32]);
    let acc = env.svm.get_account(&v).unwrap();
    assert_eq!(acc.owner, env.program);
    assert_eq!(acc.data.len(), VAULT_SIZE);
    assert_eq!(acc.lamports, env.svm.minimum_balance_for_rent_exemption(VAULT_SIZE));
}

#[test]
fn create_twice_fails() {
    let mut env = Env::new();
    let owner = Owner::new(2);
    env.create_vault(&owner, 0);
    let ix = env.create_ix(&owner);
    // Different blockhash makes it a new transaction; the vault is already ours.
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::AlreadyInitialized as u32));
}

#[test]
fn create_accepts_deposits_made_before_the_vault_existed() {
    let mut env = Env::new();
    let owner = Owner::new(3);
    let v = env.vault_address(&owner);
    env.svm.airdrop(&v, 5_000_000_000).unwrap();
    let before = env.balance(&env.payer.pubkey_addr());
    env.create_vault(&owner, 0);
    assert_eq!(env.balance(&v), 5_000_000_000);
    // The deposit already covers rent: the payer pays only the fee.
    assert_eq!(before - env.balance(&env.payer.pubkey_addr()), 5_000);
    assert_eq!(env.state(&v).root, owner.main(0).root());
}

#[test]
fn create_rejects_an_address_for_another_root() {
    let mut env = Env::new();
    let owner = Owner::new(4);
    let other = Owner::new(5);
    let mut ix = env.create_ix(&owner);
    ix.accounts[0] = AccountMeta::new(env.vault_address(&other), false);
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::InvalidVault as u32));
}

#[test]
fn create_rejects_a_zero_root() {
    let mut env = Env::new();
    let owner = Owner::new(6);
    let mut ix = env.create_ix(&owner);
    ix.data[33..65].fill(0);
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::ZeroRoot as u32));
}
