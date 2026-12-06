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

#[test]
fn a_guardian_leaf_proposes_a_new_root_with_a_seven_day_delay() {
    let mut env = Env::new();
    let owner = Owner::new(52);
    let v = env.create_vault(&owner, SOL);
    env.send(&[env.set_guardian_ix(&owner, &v, 0, owner.guardian(1).root())]).unwrap();
    let new_root = owner.main(1).root();
    env.send(&[env.propose_ix(&owner, &v, 0, new_root)]).unwrap();
    let s = env.state(&v);
    assert_eq!((s.pending_root, s.recovery_ready_at, s.next_guardian_leaf), (new_root, NOW + 7 * 86_400, 1));
    // The main root is unchanged until the recovery is executed.
    assert_eq!(s.root, owner.main(0).root());
}

#[test]
fn propose_needs_a_guardian_an_unused_leaf_and_a_guardian_signature() {
    let mut env = Env::new();
    let owner = Owner::new(53);
    let v = env.create_vault(&owner, SOL);
    let new_root = owner.main(1).root();
    // No guardian yet (the guardian tree of epoch 0 is never valid).
    assert_eq!(custom(&env.send(&[env.propose_ix(&owner, &v, 0, new_root)])), Some(VaultError::NoGuardian as u32));
    env.send(&[env.set_guardian_ix(&owner, &v, 0, owner.guardian(1).root())]).unwrap();
    let ix = env.propose_ix(&owner, &v, 3, new_root);
    env.send(std::slice::from_ref(&ix)).unwrap();
    assert_eq!(custom(&env.send(&[ix])), Some(VaultError::LeafUsed as u32));
    assert_eq!(custom(&env.send(&[env.propose_ix(&owner, &v, 2, new_root)])), Some(VaultError::LeafUsed as u32));
    // A main-tree signature cannot propose: the digest names the guardian tree and its root differs.
    let main_signed = env.main_ix(
        &owner,
        &v,
        5,
        leaf_vault::digest::Action::ProposeRecovery { new_root },
        leaf_vault::instruction::Args::ProposeRecovery { new_root },
        vec![],
    );
    assert_eq!(custom(&env.send(&[main_signed])), Some(VaultError::BadSignature as u32));
    assert_eq!(custom(&env.send(&[env.propose_ix(&owner, &v, 4, [0; 32])])), Some(VaultError::ZeroRoot as u32));
}

#[test]
fn a_replaced_guardian_cannot_propose() {
    let mut env = Env::new();
    let owner = Owner::new(54);
    let v = env.create_vault(&owner, SOL);
    env.send(&[env.set_guardian_ix(&owner, &v, 0, owner.guardian(1).root())]).unwrap();
    // Signed by guardian epoch 1, submitted after the guardian moved to epoch 2.
    let stale = env.propose_ix(&owner, &v, 0, owner.main(1).root());
    env.send(&[env.set_guardian_ix(&owner, &v, 1, owner.guardian(2).root())]).unwrap();
    assert_eq!(custom(&env.send(&[stale])), Some(VaultError::BadSignature as u32));
}

#[test]
fn the_vault_pays_the_relayer_of_a_guardian_proposal() {
    use leaf_vault::digest::{Action, Signed};
    use leaf_vault::instruction::Args;
    use solana_keypair::Keypair;
    use solana_signer::Signer;

    let mut env = Env::new();
    let owner = Owner::new(55);
    let v = env.create_vault(&owner, SOL);
    env.send(&[env.set_guardian_ix(&owner, &v, 0, owner.guardian(1).root())]).unwrap();
    let relayer = Keypair::new();
    env.svm.airdrop(&relayer.pubkey(), SOL).unwrap();
    let new_root = owner.main(1).root();
    let signed = Signed { leaf: 0, expires_at: LATER, relay_fee: 20_000 };
    let action = Action::ProposeRecovery { new_root };
    let proof = owner.guardian(1).prove(0, &env.digest_for(&v, &signed, &action));
    let ix = env.signed_ix(&v, &relayer.pubkey(), &signed, Some(&proof), &Args::ProposeRecovery { new_root }, vec![]);
    let (vault_before, relayer_before) = (env.balance(&v), env.balance(&relayer.pubkey()));
    env.send_with(&[ix], &relayer, &[]).unwrap();
    assert_eq!(env.balance(&v), vault_before - 20_000);
    assert_eq!(env.balance(&relayer.pubkey()), relayer_before + 20_000 - 5_000);
}
