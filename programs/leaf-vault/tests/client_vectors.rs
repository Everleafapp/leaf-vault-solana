//! Cross-check: actions signed by the TypeScript client with the Everleaf Quantum Kit
//! (client/scripts/gen-vectors.ts) are accepted by the program, and the program's digests and addresses match the
//! client's byte for byte.
mod common;

use common::*;
use leaf_vault::digest::{digest, Action, Signed};
use leaf_vault::instruction::{Args, Proof, VaultInstruction};
use leaf_vault::signer::pub_seed_of;
use leaf_vault::state::{vault_id, VAULT_SEED};
use serde_json::Value;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_program::pubkey::Pubkey;
use solana_signer::Signer;

fn h32(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap()
}

#[test]
fn client_signed_actions_run_on_the_program() {
    let v: Value = serde_json::from_str(include_str!("../../../tests/vectors/client-actions.json")).unwrap();
    let program = Address::new_from_array(h32(&v["programId"]));
    let cluster = h32(&v["cluster"]);
    let (first_root, pub_seed) = (h32(&v["firstRoot"]), h32(&v["pubSeed"]));
    assert_eq!(pub_seed_of(&h32(&v["solanaSeed"])), pub_seed);
    let id = vault_id(&cluster, &first_root, &pub_seed);
    assert_eq!(id, h32(&v["vaultId"]));
    let (pda, bump) = Pubkey::find_program_address(&[VAULT_SEED, &id], &Pubkey::new_from_array(program.to_bytes()));
    assert_eq!(pda.to_bytes(), h32(&v["vault"]));
    assert_eq!(bump as u64, v["bump"].as_u64().unwrap());

    let mut env = Env::with_program(program);
    let vault = Address::new_from_array(pda.to_bytes());
    let recipient = Address::new_from_array(h32(&v["recipient"]));
    let create = Instruction {
        program_id: program,
        accounts: vec![
            AccountMeta::new(vault, false),
            AccountMeta::new(env.payer.pubkey(), true),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
        ],
        data: hex::decode(v["createData"].as_str().unwrap()).unwrap(),
    };
    env.send(&[create]).unwrap();
    env.svm.airdrop(&vault, 2_000_000_000).unwrap();

    let steps = v["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 6);
    for st in steps {
        let name = st["name"].as_str().unwrap();
        let data = hex::decode(st["data"].as_str().unwrap()).unwrap();
        let (signed, args) = match VaultInstruction::unpack(&data).unwrap() {
            VaultInstruction::Signed { signed, proof: Proof::Inline(_), args } => (signed, args),
            other => panic!("{name}: {other:?}"),
        };
        assert_eq!(
            signed,
            Signed { leaf: st["leaf"].as_u64().unwrap() as u32, expires_at: 4_000_000_000, relay_fee: 0 }
        );
        let (action, extra) = match args {
            Args::WithdrawSol { lamports } => (
                Action::WithdrawSol { recipient: recipient.to_bytes(), lamports },
                vec![AccountMeta::new(recipient, false)],
            ),
            Args::SetGuardian { guardian_root } => (Action::SetGuardian { guardian_root }, vec![]),
            Args::ProposeRecovery { new_root } => (Action::ProposeRecovery { new_root }, vec![]),
            Args::CancelRecovery => (Action::CancelRecovery, vec![]),
            Args::Regrow { new_root } => (Action::Regrow { new_root }, vec![]),
            Args::TransferToken { .. } => unreachable!(),
        };
        let epoch = st["epoch"].as_u64().unwrap() as u32;
        assert_eq!(
            digest(&cluster, &program.to_bytes(), &vault.to_bytes(), epoch, &signed, &action),
            h32(&st["digest"]),
            "{name}"
        );
        let mut accounts = vec![
            AccountMeta::new(vault, false),
            AccountMeta::new(env.payer.pubkey(), true),
            AccountMeta::new_readonly(program, false),
        ];
        accounts.extend(extra);
        env.send(&[Instruction { program_id: program, accounts, data }])
            .unwrap_or_else(|e| panic!("{name}: {:?}", e.err));
    }
    let s = env.state(&vault);
    assert_eq!(
        (s.root, s.epoch, s.next_leaf, s.guardian_root, s.guardian_epoch),
        (h32(&v["newRoot"]), 1, 1, h32(&v["guardianRoot"]), 1)
    );
    assert_eq!(s.pending_root, [0; 32]);
    assert_eq!(env.balance(&recipient), 750_000_000);
}
