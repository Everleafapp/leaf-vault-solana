mod common;

use common::*;
use leaf_vault::error::VaultError;

const SOL: u64 = 1_000_000_000;

#[test]
fn set_guardian_installs_replaces_and_removes() {
    let mut env = Env::new();
    let owner = Owner::new(50);
    let v = env.create_vault(&owner, SOL);
    let g1 = owner.guardian(1).root();
    env.send(&[env.set_guardian_ix(&owner, &v, 0, g1)]).unwrap();
    let s = env.state(&v);
    assert_eq!((s.guardian_root, s.guardian_epoch, s.next_guardian_leaf), (g1, 1, 0));
    // A reserved leaf may set it too.
    let g2 = owner.guardian(2).root();
    env.send(&[env.set_guardian_ix(&owner, &v, 4080, g2)]).unwrap();
    let s = env.state(&v);
    assert_eq!((s.guardian_root, s.guardian_epoch, s.next_reserved), (g2, 2, 4081));
    // Zero removes it.
    env.send(&[env.set_guardian_ix(&owner, &v, 1, [0; 32])]).unwrap();
    assert_eq!(env.state(&v).guardian_root, [0; 32]);
}

#[test]
fn set_guardian_needs_a_valid_main_signature() {
    let mut env = Env::new();
    let owner = Owner::new(51);
    let v = env.create_vault(&owner, SOL);
    let mut ix = env.set_guardian_ix(&owner, &v, 0, owner.guardian(1).root());
    let n = ix.data.len();
    ix.data[n - 1] ^= 1; // another guardian root than signed
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::BadSignature as u32));
}
