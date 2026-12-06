mod common;

use common::*;
use leaf_vault::error::VaultError;
use solana_address::Address;

const SOL: u64 = 1_000_000_000;

#[test]
fn regrow_installs_a_new_tree_and_retires_the_old_one() {
    let mut env = Env::new();
    let owner = Owner::new(40);
    let v = env.create_vault(&owner, 3 * SOL);
    let to = Address::new_unique();
    env.send(&[env.withdraw_ix(&owner, &v, 0, &to, SOL)]).unwrap();
    // Signed by epoch 0 for leaf 10 before the regrow, submitted after it.
    let stale = env.withdraw_ix(&owner, &v, 10, &to, SOL);

    let new_root = owner.main(1).root();
    env.send(&[env.regrow_ix(&owner, &v, 1, new_root)]).unwrap();
    let s = env.state(&v);
    assert_eq!((s.root, s.epoch, s.next_leaf, s.next_reserved), (new_root, 1, 0, 4080));

    assert_eq!(custom(&env.send(&[stale])), Some(VaultError::BadSignature as u32));
    // The new tree signs from leaf 0 again.
    env.send(&[env.withdraw_ix(&owner, &v, 0, &to, SOL)]).unwrap();
    assert_eq!(env.balance(&to), 2 * SOL);
}

#[test]
fn a_reserved_leaf_can_regrow() {
    let mut env = Env::new();
    let owner = Owner::new(41);
    let v = env.create_vault(&owner, SOL);
    env.send(&[env.regrow_ix(&owner, &v, 4080, owner.main(1).root())]).unwrap();
    assert_eq!(env.state(&v).epoch, 1);
}

#[test]
fn regrow_to_zero_fails_and_replay_fails() {
    let mut env = Env::new();
    let owner = Owner::new(42);
    let v = env.create_vault(&owner, SOL);
    assert_eq!(custom(&env.send(&[env.regrow_ix(&owner, &v, 0, [0; 32])])), Some(VaultError::ZeroRoot as u32));
    let ix = env.regrow_ix(&owner, &v, 1, owner.main(1).root());
    env.send(std::slice::from_ref(&ix)).unwrap();
    // The same signature again: epoch 1 now, so its digest no longer matches.
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::BadSignature as u32));
}
