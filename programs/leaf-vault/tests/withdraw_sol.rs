mod common;

use common::*;
use leaf_vault::digest::{Action, Signed};
use leaf_vault::error::VaultError;
use leaf_vault::instruction::Args;
use leaf_vault::state::VAULT_SIZE;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;

const SOL: u64 = 1_000_000_000;

#[allow(clippy::too_many_arguments)]
/// A WithdrawSol instruction signed by main leaf `leaf` of `owner`'s epoch-0 tree.
fn withdraw(
    env: &Env,
    owner: &Owner,
    vault: &Address,
    relayer: &Address,
    leaf: u32,
    to: &Address,
    lamports: u64,
    fee: u64,
) -> Instruction {
    let signed = Signed { leaf, expires_at: LATER, relay_fee: fee };
    let action = Action::WithdrawSol { recipient: to.to_bytes(), lamports };
    let proof = owner.main(env.state(vault).epoch).prove(leaf, &env.digest_for(vault, &signed, &action));
    env.signed_ix(
        vault,
        relayer,
        &signed,
        Some(&proof),
        &Args::WithdrawSol { lamports },
        vec![AccountMeta::new(*to, false)],
    )
}

#[test]
fn withdraw_sol_moves_exactly_the_signed_amount() {
    let mut env = Env::new();
    let owner = Owner::new(10);
    let v = env.create_vault(&owner, 3 * SOL);
    let to = Address::new_unique();
    let ix = withdraw(&env, &owner, &v, &env.payer.pubkey(), 0, &to, SOL, 0);
    let before = env.balance(&v);
    env.send(&[ix]).unwrap();
    assert_eq!(env.balance(&to), SOL);
    assert_eq!(env.balance(&v), before - SOL);
    assert_eq!(env.state(&v).next_leaf, 1);
}

#[test]
fn replaying_a_signature_fails() {
    let mut env = Env::new();
    let owner = Owner::new(11);
    let v = env.create_vault(&owner, 3 * SOL);
    let to = Address::new_unique();
    let ix = withdraw(&env, &owner, &v, &env.payer.pubkey(), 0, &to, SOL, 0);
    env.send(std::slice::from_ref(&ix)).unwrap();
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::LeafUsed as u32));
    assert_eq!(env.balance(&to), SOL);
}

#[test]
fn leaves_may_skip_forward_but_never_go_back() {
    let mut env = Env::new();
    let owner = Owner::new(12);
    let v = env.create_vault(&owner, 3 * SOL);
    let to = Address::new_unique();
    let ix = withdraw(&env, &owner, &v, &env.payer.pubkey(), 5, &to, 1_000_000, 0);
    env.send(&[ix]).unwrap();
    assert_eq!(env.state(&v).next_leaf, 6);
    let back = withdraw(&env, &owner, &v, &env.payer.pubkey(), 4, &to, 1_000_000, 0);
    assert_eq!(custom(&env.send(&[back])), Some(VaultError::LeafUsed as u32));
}

#[test]
fn a_signature_claimed_for_another_leaf_fails() {
    let mut env = Env::new();
    let owner = Owner::new(13);
    let v = env.create_vault(&owner, 3 * SOL);
    let to = Address::new_unique();
    // Leaf 3's signature, submitted as leaf 4 (the digest then names leaf 4 too).
    let signed = Signed { leaf: 4, expires_at: LATER, relay_fee: 0 };
    let action = Action::WithdrawSol { recipient: to.to_bytes(), lamports: SOL };
    let proof = owner.main(0).prove(3, &env.digest_for(&v, &signed, &action));
    let ix = env.signed_ix(
        &v,
        &env.payer.pubkey(),
        &signed,
        Some(&proof),
        &Args::WithdrawSol { lamports: SOL },
        vec![AccountMeta::new(to, false)],
    );
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::BadSignature as u32));
}

#[test]
fn tampered_signature_path_amount_or_recipient_fails() {
    let mut env = Env::new();
    let owner = Owner::new(14);
    let v = env.create_vault(&owner, 3 * SOL);
    let to = Address::new_unique();
    let good = withdraw(&env, &owner, &v, &env.payer.pubkey(), 0, &to, SOL, 0);
    // Flip one bit in the signature (byte 22 is the first signature byte) and in the path.
    for pos in [22usize, 22 + 1_000, 22 + 2_144 + 5] {
        let mut ix = good.clone();
        ix.data[pos] ^= 1;
        assert_eq!(custom(&env.send(&[ix])), Some(VaultError::BadSignature as u32), "byte {pos}");
    }
    // More lamports than signed.
    let mut ix = good.clone();
    let n = ix.data.len();
    ix.data[n - 8..].copy_from_slice(&(2 * SOL).to_le_bytes());
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::BadSignature as u32));
    // Another recipient.
    let mut ix = good.clone();
    ix.accounts[3] = AccountMeta::new(Address::new_unique(), false);
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::BadSignature as u32));
    // A higher relay fee than signed.
    let mut ix = good.clone();
    ix.data[13..21].copy_from_slice(&1u64.to_le_bytes());
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::BadSignature as u32));
    // The untouched instruction still works.
    env.send(&[good]).unwrap();
    assert_eq!(env.balance(&to), SOL);
}

#[test]
fn a_signature_for_one_vault_fails_on_another() {
    let mut env = Env::new();
    let owner = Owner::new(15);
    let other = Owner::new(16);
    let v = env.create_vault(&owner, 3 * SOL);
    let w = env.create_vault(&other, 3 * SOL);
    let to = Address::new_unique();
    let mut ix = withdraw(&env, &owner, &v, &env.payer.pubkey(), 0, &to, SOL, 0);
    ix.accounts[0] = AccountMeta::new(w, false);
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::BadSignature as u32));
    // A non-vault account is refused outright.
    let mut ix = withdraw(&env, &owner, &v, &env.payer.pubkey(), 1, &to, SOL, 0);
    ix.accounts[0] = AccountMeta::new(to, false);
    env.svm.airdrop(&to, SOL).unwrap();
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::InvalidVault as u32));
}

#[test]
fn expired_actions_fail() {
    let mut env = Env::new();
    let owner = Owner::new(17);
    let v = env.create_vault(&owner, 3 * SOL);
    let to = Address::new_unique();
    let ix = withdraw(&env, &owner, &v, &env.payer.pubkey(), 0, &to, SOL, 0);
    env.set_time(LATER + 1);
    assert_eq!(custom(&env.send(std::slice::from_ref(&ix))), Some(VaultError::Expired as u32));
    env.set_time(LATER);
    env.send(&[ix]).unwrap();
}

#[test]
fn the_vault_keeps_its_rent_floor() {
    let mut env = Env::new();
    let owner = Owner::new(18);
    let v = env.create_vault(&owner, SOL);
    let to = Address::new_unique();
    let ix = withdraw(&env, &owner, &v, &env.payer.pubkey(), 0, &to, SOL + 1, 0);
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::InsufficientFunds as u32));
    let ix = withdraw(&env, &owner, &v, &env.payer.pubkey(), 1, &to, SOL, 0);
    env.send(&[ix]).unwrap();
    assert_eq!(env.balance(&v), env.svm.minimum_balance_for_rent_exemption(VAULT_SIZE));
}

#[test]
fn any_relayer_can_submit_and_is_paid_the_signed_fee() {
    let mut env = Env::new();
    let owner = Owner::new(19);
    let v = env.create_vault(&owner, 3 * SOL);
    let relayer = Keypair::new();
    env.svm.airdrop(&relayer.pubkey(), SOL).unwrap();
    let to = Address::new_unique();
    let ix = withdraw(&env, &owner, &v, &relayer.pubkey(), 0, &to, SOL, 7_000);
    let before = env.balance(&relayer.pubkey());
    env.send_with(&[ix], &relayer, &[]).unwrap();
    // Paid 7,000 lamports, spent the 5,000 lamport signature fee.
    assert_eq!(env.balance(&relayer.pubkey()), before + 7_000 - 5_000);
    assert_eq!(env.balance(&to), SOL);
}

#[test]
fn reserved_and_out_of_range_leaves_cannot_withdraw() {
    let mut env = Env::new();
    let owner = Owner::new(20);
    let v = env.create_vault(&owner, 3 * SOL);
    let to = Address::new_unique();
    let ix = withdraw(&env, &owner, &v, &env.payer.pubkey(), 4080, &to, SOL, 0);
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::ReservedLeafAction as u32));
    let mut ix = withdraw(&env, &owner, &v, &env.payer.pubkey(), 0, &to, SOL, 0);
    ix.data[1..5].copy_from_slice(&4096u32.to_le_bytes());
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::LeafOutOfRange as u32));
}

#[test]
fn the_recipient_cannot_be_the_vault() {
    let mut env = Env::new();
    let owner = Owner::new(21);
    let v = env.create_vault(&owner, 3 * SOL);
    let ix = withdraw(&env, &owner, &v, &env.payer.pubkey(), 0, &v, SOL, 0);
    assert!(env.send(&[ix]).is_err());
}
