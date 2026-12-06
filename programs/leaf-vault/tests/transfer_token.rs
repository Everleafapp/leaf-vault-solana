mod common;

use common::*;
use leaf_vault::digest::{Action, Signed};
use leaf_vault::error::VaultError;
use leaf_vault::instruction::Args;
use leaf_vault::processor::{TOKEN_2022_PROGRAM, TOKEN_PROGRAM};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_signer::Signer;

const DECIMALS: u8 = 6;

fn token_program(p: &solana_program::pubkey::Pubkey) -> Address {
    addr(p)
}

/// SPL Mint layout (82 bytes): no mint authority needed for the test.
fn put_mint(env: &mut Env, program: Address) -> Address {
    let mint = Address::new_unique();
    let mut d = vec![0u8; 82];
    d[36..44].copy_from_slice(&1_000_000_000u64.to_le_bytes()); // supply
    d[44] = DECIMALS;
    d[45] = 1; // initialized
    let lamports = env.svm.minimum_balance_for_rent_exemption(82);
    env.svm.set_account(mint, Account { lamports, data: d, owner: program, executable: false, rent_epoch: 0 }).unwrap();
    mint
}

/// SPL token account layout (165 bytes).
fn put_token_account(env: &mut Env, program: Address, mint: &Address, owner: &Address, amount: u64) -> Address {
    let a = Address::new_unique();
    let mut d = vec![0u8; 165];
    d[..32].copy_from_slice(&mint.to_bytes());
    d[32..64].copy_from_slice(&owner.to_bytes());
    d[64..72].copy_from_slice(&amount.to_le_bytes());
    d[108] = 1; // initialized
    let lamports = env.svm.minimum_balance_for_rent_exemption(165);
    env.svm.set_account(a, Account { lamports, data: d, owner: program, executable: false, rent_epoch: 0 }).unwrap();
    a
}

fn token_amount(env: &Env, a: &Address) -> u64 {
    u64::from_le_bytes(env.svm.get_account(a).unwrap().data[64..72].try_into().unwrap())
}

struct Setup {
    env: Env,
    owner: Owner,
    vault: Address,
    program: Address,
    mint: Address,
    source: Address,
    dest: Address,
}

fn setup(tag: u8, program: Address) -> Setup {
    let mut env = Env::new();
    let owner = Owner::new(tag);
    let vault = env.create_vault(&owner, 1_000_000_000);
    let mint = put_mint(&mut env, program);
    let source = put_token_account(&mut env, program, &mint, &vault, 500_000);
    let dest = put_token_account(&mut env, program, &mint, &Address::new_unique(), 0);
    Setup { env, owner, vault, program, mint, source, dest }
}

fn transfer(s: &Setup, leaf: u32, amount: u64, sign_amount: u64) -> Instruction {
    let signed = Signed { leaf, expires_at: LATER, relay_fee: 0 };
    let action = Action::TransferToken {
        token_program: s.program.to_bytes(),
        mint: s.mint.to_bytes(),
        destination: s.dest.to_bytes(),
        amount: sign_amount,
        decimals: DECIMALS,
    };
    let proof = s.owner.main(0).prove(leaf, &s.env.digest_for(&s.vault, &signed, &action));
    s.env.signed_ix(
        &s.vault,
        &s.env.payer.pubkey(),
        &signed,
        Some(&proof),
        &Args::TransferToken { amount, decimals: DECIMALS },
        vec![
            AccountMeta::new_readonly(s.program, false),
            AccountMeta::new(s.source, false),
            AccountMeta::new_readonly(s.mint, false),
            AccountMeta::new(s.dest, false),
        ],
    )
}

#[test]
fn transfer_token_moves_exactly_the_signed_amount() {
    for (tag, p) in [(30u8, TOKEN_PROGRAM), (31, TOKEN_2022_PROGRAM)] {
        let mut s = setup(tag, token_program(&p));
        let ix = transfer(&s, 0, 123_456, 123_456);
        let meta = s.env.send(&[ix]).unwrap();
        println!("TransferToken via {p}: {} CU", meta.compute_units_consumed);
        assert_eq!(token_amount(&s.env, &s.source), 500_000 - 123_456);
        assert_eq!(token_amount(&s.env, &s.dest), 123_456);
        assert_eq!(s.env.state(&s.vault).next_leaf, 1);
    }
}

#[test]
fn transfer_token_replay_and_tampering_fail() {
    let mut s = setup(32, token_program(&TOKEN_PROGRAM));
    let ix = transfer(&s, 0, 1_000, 1_000);
    s.env.send(std::slice::from_ref(&ix)).unwrap();
    assert_eq!(custom(&s.env.send(&[ix])), Some(VaultError::LeafUsed as u32));
    // Amount above the signed one.
    let ix = transfer(&s, 1, 2_000, 1_000);
    assert_eq!(custom(&s.env.send(&[ix])), Some(VaultError::BadSignature as u32));
    // Another destination account.
    let other = put_token_account(&mut s.env, s.program, &s.mint, &Address::new_unique(), 0);
    let mut ix = transfer(&s, 2, 1_000, 1_000);
    ix.accounts[6] = AccountMeta::new(other, false);
    assert_eq!(custom(&s.env.send(&[ix])), Some(VaultError::BadSignature as u32));
    assert_eq!(token_amount(&s.env, &s.dest), 1_000);
}

#[test]
fn only_spl_token_programs_are_accepted() {
    let s = setup(33, token_program(&TOKEN_PROGRAM));
    let mut ix = transfer(&s, 0, 1_000, 1_000);
    ix.accounts[3] = AccountMeta::new_readonly(SYSTEM_PROGRAM, false);
    let mut env = s.env;
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::InvalidTokenProgram as u32));
}

#[test]
fn a_failed_token_transfer_spends_nothing() {
    let mut s = setup(34, token_program(&TOKEN_PROGRAM));
    // More than the source holds: the token program fails, the whole transaction reverts.
    let ix = transfer(&s, 0, 600_000, 600_000);
    assert!(s.env.send(&[ix]).is_err());
    assert_eq!(s.env.state(&s.vault).next_leaf, 0);
    assert_eq!(token_amount(&s.env, &s.source), 500_000);
}

#[test]
fn reserved_leaves_cannot_move_tokens() {
    let mut s = setup(35, token_program(&TOKEN_PROGRAM));
    let ix = transfer(&s, 4085, 1_000, 1_000);
    assert_eq!(custom(&s.env.send(&[ix])), Some(VaultError::ReservedLeafAction as u32));
}

#[test]
fn transfer_token_works_from_a_staged_proof() {
    let mut s = setup(36, token_program(&TOKEN_PROGRAM));
    let signed = Signed { leaf: 0, expires_at: LATER, relay_fee: 0 };
    let action = Action::TransferToken {
        token_program: s.program.to_bytes(),
        mint: s.mint.to_bytes(),
        destination: s.dest.to_bytes(),
        amount: 42,
        decimals: DECIMALS,
    };
    let proof = s.owner.main(0).prove(0, &s.env.digest_for(&s.vault, &signed, &action));
    let payer = s.env.payer.pubkey();
    for ix in s.env.stage_ixs(&s.vault, &payer, &proof, 900) {
        s.env.send(&[ix]).unwrap();
    }
    let ix = s.env.signed_ix(
        &s.vault,
        &payer,
        &signed,
        None,
        &Args::TransferToken { amount: 42, decimals: DECIMALS },
        vec![
            AccountMeta::new_readonly(s.program, false),
            AccountMeta::new(s.source, false),
            AccountMeta::new_readonly(s.mint, false),
            AccountMeta::new(s.dest, false),
        ],
    );
    s.env.send(&[ix]).unwrap();
    assert_eq!(token_amount(&s.env, &s.dest), 42);
    assert_eq!(s.env.balance(&s.env.buffer_address(&s.vault, &payer)), 0);
}
