mod common;

use common::*;
use leaf_vault::error::VaultError;
use solana_address::Address;
use solana_keypair::Keypair;
use solana_signer::Signer;

const SOL: u64 = 1_000_000_000;
const DELAY: i64 = 7 * 86_400;

/// A vault with a guardian and a recovery proposed at NOW.
fn proposed(tag: u8) -> (Env, Owner, Address) {
    let mut env = Env::new();
    let owner = Owner::new(tag);
    let v = env.create_vault(&owner, 3 * SOL);
    env.send(&[env.set_guardian_ix(&owner, &v, 0, owner.guardian(1).root())]).unwrap();
    env.send(&[env.propose_ix(&owner, &v, 0, owner.main(1).root())]).unwrap();
    (env, owner, v)
}

#[test]
fn recovery_waits_the_full_delay_then_anyone_installs_it() {
    let (mut env, owner, v) = proposed(60);
    env.set_time(NOW + DELAY - 1);
    assert_eq!(custom(&env.send(&[env.execute_recovery_ix(&v)])), Some(VaultError::RecoveryNotReady as u32));
    env.set_time(NOW + DELAY);
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), SOL).unwrap();
    let ix = env.execute_recovery_ix(&v);
    env.send_with(&[ix], &stranger, &[]).unwrap();
    let s = env.state(&v);
    assert_eq!(
        (s.root, s.epoch, s.next_leaf, s.pending_root, s.recovery_ready_at),
        (owner.main(1).root(), 1, 0, [0; 32], 0)
    );
    // The recovered tree spends; signatures must not expire before the new clock.
    env.set_time(NOW);
    let to = Address::new_unique();
    env.send(&[env.withdraw_ix(&owner, &v, 0, &to, SOL)]).unwrap();
    assert_eq!(env.balance(&to), SOL);
}

#[test]
fn nothing_to_execute_without_a_proposal() {
    let mut env = Env::new();
    let owner = Owner::new(61);
    let v = env.create_vault(&owner, SOL);
    assert_eq!(custom(&env.send(&[env.execute_recovery_ix(&v)])), Some(VaultError::NoPendingRecovery as u32));
    let (mut env, _, v) = proposed(62);
    env.set_time(NOW + DELAY);
    env.send(&[env.execute_recovery_ix(&v)]).unwrap();
    assert_eq!(custom(&env.send(&[env.execute_recovery_ix(&v)])), Some(VaultError::NoPendingRecovery as u32));
}

#[test]
fn a_new_proposal_restarts_the_delay() {
    let (mut env, owner, v) = proposed(63);
    env.set_time(NOW + DELAY - 10);
    env.send(&[env.propose_ix(&owner, &v, 1, owner.main(2).root())]).unwrap();
    env.set_time(NOW + DELAY);
    assert_eq!(custom(&env.send(&[env.execute_recovery_ix(&v)])), Some(VaultError::RecoveryNotReady as u32));
    env.set_time(NOW + 2 * DELAY - 10);
    env.send(&[env.execute_recovery_ix(&v)]).unwrap();
    assert_eq!(env.state(&v).root, owner.main(2).root());
}

#[test]
fn the_main_tree_keeps_spending_while_a_recovery_is_pending() {
    let (mut env, owner, v) = proposed(64);
    let to = Address::new_unique();
    env.send(&[env.withdraw_ix(&owner, &v, 1, &to, SOL)]).unwrap();
    assert_eq!(env.state(&v).pending_root, owner.main(1).root());
}

#[test]
fn regrow_and_set_guardian_cancel_a_pending_recovery() {
    let (mut env, owner, v) = proposed(65);
    env.send(&[env.regrow_ix(&owner, &v, 1, owner.main(3).root())]).unwrap();
    assert_eq!(env.state(&v).pending_root, [0; 32]);
    env.set_time(NOW + DELAY);
    assert_eq!(custom(&env.send(&[env.execute_recovery_ix(&v)])), Some(VaultError::NoPendingRecovery as u32));

    let (mut env, owner, v) = proposed(66);
    env.send(&[env.set_guardian_ix(&owner, &v, 1, owner.guardian(2).root())]).unwrap();
    assert_eq!(env.state(&v).pending_root, [0; 32]);
}

#[test]
fn the_main_tree_cancels_a_recovery_even_with_a_reserved_leaf() {
    let (mut env, owner, v) = proposed(67);
    env.send(&[env.cancel_ix(&owner, &v, 4080)]).unwrap();
    let s = env.state(&v);
    assert_eq!(
        (s.pending_root, s.recovery_ready_at, s.next_reserved, s.root),
        ([0; 32], 0, 4081, owner.main(0).root())
    );
    env.set_time(NOW + DELAY);
    assert_eq!(custom(&env.send(&[env.execute_recovery_ix(&v)])), Some(VaultError::NoPendingRecovery as u32));
    // Nothing left to cancel.
    env.set_time(NOW);
    assert_eq!(custom(&env.send(&[env.cancel_ix(&owner, &v, 1)])), Some(VaultError::NoPendingRecovery as u32));
}

#[test]
fn a_guardian_signature_cannot_cancel() {
    let (mut env, owner, v) = proposed(68);
    let ix = env.guardian_ix(
        &owner,
        &v,
        1,
        leaf_vault::digest::Action::CancelRecovery,
        leaf_vault::instruction::Args::CancelRecovery,
    );
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::BadSignature as u32));
}
