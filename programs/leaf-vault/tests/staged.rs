//! Staged mode: the signature and path are uploaded into the relayer's buffer in transactions that fit the classic
//! 1,232-byte limit, then the action reads them from there.
mod common;

use common::*;
use leaf_vault::digest::{Action, Signed};
use leaf_vault::error::VaultError;
use leaf_vault::instruction::Args;
use leaf_vault::state::BUFFER_SIZE;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;

const SOL: u64 = 1_000_000_000;
const CHUNK: usize = 900;

struct Case {
    env: Env,
    vault: Address,
    to: Address,
    proof: Vec<u8>,
    action_ix: Instruction,
}

fn case(tag: u8) -> Case {
    let mut env = Env::new();
    let owner = Owner::new(tag);
    let vault = env.create_vault(&owner, 3 * SOL);
    let to = Address::new_unique();
    let signed = Signed { leaf: 0, expires_at: LATER, relay_fee: 0 };
    let action = Action::WithdrawSol { recipient: to.to_bytes(), lamports: SOL };
    let proof = owner.main(0).prove(0, &env.digest_for(&vault, &signed, &action));
    let action_ix = env.signed_ix(
        &vault,
        &env.payer.pubkey(),
        &signed,
        None,
        &Args::WithdrawSol { lamports: SOL },
        vec![AccountMeta::new(to, false)],
    );
    Case { env, vault, to, proof, action_ix }
}

#[test]
fn staged_withdraw_fits_classic_transactions_and_closes_the_buffer() {
    let mut c = case(70);
    let payer = c.env.payer.pubkey();
    let stages = c.env.stage_ixs(&c.vault, &payer, &c.proof, CHUNK);
    assert_eq!(stages.len(), 3);
    let start = c.env.balance(&payer);
    for ix in &stages {
        assert!(tx_size(std::slice::from_ref(ix), &payer) <= CLASSIC_TX_LIMIT);
        c.env.send(std::slice::from_ref(ix)).unwrap();
    }
    let buffer = c.env.buffer_address(&c.vault, &payer);
    assert_eq!(c.env.svm.get_account(&buffer).unwrap().data.len(), BUFFER_SIZE);
    assert!(tx_size(std::slice::from_ref(&c.action_ix), &payer) <= CLASSIC_TX_LIMIT);
    c.env.send(std::slice::from_ref(&c.action_ix)).unwrap();
    assert_eq!(c.env.balance(&c.to), SOL);
    // Buffer closed, rent back: the relayer spent only the four 5,000-lamport fees.
    assert_eq!(c.env.balance(&buffer), 0);
    assert_eq!(start - c.env.balance(&payer), 4 * 5_000);
}

#[test]
fn a_tampered_buffer_is_a_bad_signature_and_can_be_fixed() {
    let mut c = case(71);
    let payer = c.env.payer.pubkey();
    let mut bad = c.proof.clone();
    bad[1_234] ^= 1;
    for ix in c.env.stage_ixs(&c.vault, &payer, &bad, CHUNK) {
        c.env.send(&[ix]).unwrap();
    }
    assert_eq!(custom(&c.env.send(std::slice::from_ref(&c.action_ix))), Some(VaultError::BadSignature as u32));
    // Re-staging the right bytes over it works.
    for ix in c.env.stage_ixs(&c.vault, &payer, &c.proof, CHUNK) {
        c.env.send(&[ix]).unwrap();
    }
    c.env.send(std::slice::from_ref(&c.action_ix)).unwrap();
}

#[test]
fn another_relayers_buffer_cannot_be_used() {
    let mut c = case(72);
    let payer = c.env.payer.pubkey();
    for ix in c.env.stage_ixs(&c.vault, &payer, &c.proof, CHUNK) {
        c.env.send(&[ix]).unwrap();
    }
    let other = Keypair::new();
    c.env.svm.airdrop(&other.pubkey(), SOL).unwrap();
    let mut ix = c.action_ix.clone();
    ix.accounts[1] = AccountMeta::new(other.pubkey(), true);
    // The payer's buffer, submitted by another relayer.
    assert_eq!(custom(&c.env.send_with(&[ix], &other, &[])), Some(VaultError::InvalidBuffer as u32));
}

#[test]
fn staging_checks_bounds_vault_and_address() {
    let mut c = case(73);
    let payer = c.env.payer.pubkey();
    let mut ix = c.env.stage_ixs(&c.vault, &payer, &c.proof[..10], CHUNK).remove(0);
    ix.data[1..3].copy_from_slice(&(2_528u16 - 9).to_le_bytes());
    assert_eq!(custom(&c.env.send(&[ix])), Some(VaultError::BufferOverflow as u32));
    // A buffer at another address than ["sig", vault, relayer].
    let mut ix = c.env.stage_ixs(&c.vault, &payer, &c.proof[..10], CHUNK).remove(0);
    ix.accounts[0] = AccountMeta::new(Address::new_unique(), false);
    assert_eq!(custom(&c.env.send(&[ix])), Some(VaultError::InvalidBuffer as u32));
    // Not a vault.
    let mut ix = c.env.stage_ixs(&c.vault, &payer, &c.proof[..10], CHUNK).remove(0);
    ix.accounts[2] = AccountMeta::new_readonly(c.to, false);
    assert_eq!(custom(&c.env.send(&[ix])), Some(VaultError::InvalidVault as u32));
}

#[test]
fn inline_mode_needs_a_large_transaction() {
    // Documented in DESIGN.md: inline proofs need the 4,096-byte transaction size.
    let mut env = Env::new();
    let owner = Owner::new(74);
    let v = env.create_vault(&owner, 3 * SOL);
    let ix = env.withdraw_ix(&owner, &v, 0, &Address::new_unique(), SOL);
    let size = tx_size(std::slice::from_ref(&ix), &env.payer.pubkey());
    assert!(size > CLASSIC_TX_LIMIT && size <= 4_096, "inline tx is {size} bytes");
    println!("inline WithdrawSol transaction: {size} bytes");
}

#[test]
fn close_buffer_returns_the_rent_to_its_relayer_only() {
    let mut c = case(75);
    let payer = c.env.payer.pubkey();
    for ix in c.env.stage_ixs(&c.vault, &payer, &c.proof, CHUNK) {
        c.env.send(&[ix]).unwrap();
    }
    let buffer = c.env.buffer_address(&c.vault, &payer);
    let rent = c.env.balance(&buffer);
    assert!(rent > 0);
    // Someone else cannot close it (the PDA check fails for their key).
    let other = Keypair::new();
    c.env.svm.airdrop(&other.pubkey(), SOL).unwrap();
    let mut ix = c.env.close_buffer_ix(&c.vault, &payer);
    ix.accounts[1] = AccountMeta::new(other.pubkey(), true);
    assert_eq!(custom(&c.env.send_with(&[ix], &other, &[])), Some(VaultError::InvalidBuffer as u32));

    let before = c.env.balance(&payer);
    c.env.send(&[c.env.close_buffer_ix(&c.vault, &payer)]).unwrap();
    assert_eq!(c.env.balance(&payer), before + rent - 5_000);
    assert_eq!(c.env.balance(&buffer), 0);
    // The action now has no buffer to read.
    assert_eq!(custom(&c.env.send(std::slice::from_ref(&c.action_ix))), Some(VaultError::InvalidBuffer as u32));
}
