//! Shared harness for the program tests: litesvm with the built program (`cargo build-sbf` first), cached trees,
//! and builders for every instruction.
#![allow(dead_code, clippy::result_large_err)]

use leaf_vault::digest::{digest, Action, Signed};
use leaf_vault::instruction::{encode, Args};
use leaf_vault::params::{KIND_GUARDIAN, KIND_MAIN};
use leaf_vault::signer::{pub_seed_of, tree_key_with_pub_seed, Tree};
use leaf_vault::state::{vault_id, VaultState, BUFFER_SEED, VAULT_SEED};
use litesvm::types::{FailedTransactionMetadata, TransactionMetadata};
use litesvm::LiteSVM;
use solana_address::Address;
use solana_instruction::{error::InstructionError, AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_program::pubkey::Pubkey;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

pub const SYSTEM_PROGRAM: Address = Address::new_from_array([0u8; 32]);
pub const CLUSTER: [u8; 32] = [0xc1; 32];
pub const NOW: i64 = 1_800_000_000;
pub const LATER: i64 = NOW + 60 * 86_400;

pub fn addr(p: &Pubkey) -> Address {
    Address::new_from_array(p.to_bytes())
}
pub fn bytes(a: &Address) -> [u8; 32] {
    a.to_bytes()
}

/// Trees take a few seconds to build: build each (seed, pub_seed, kind, epoch) once per test binary.
pub fn tree(seed: [u8; 32], pub_seed: [u8; 32], kind: u8, epoch: u32) -> Arc<Tree> {
    type Key = ([u8; 32], [u8; 32], u8, u32);
    type Cache = Mutex<HashMap<Key, Arc<OnceLock<Arc<Tree>>>>>;
    static CACHE: OnceLock<Cache> = OnceLock::new();
    let cell = {
        let mut m = CACHE.get_or_init(Default::default).lock().unwrap();
        m.entry((seed, pub_seed, kind, epoch)).or_default().clone()
    };
    cell.get_or_init(|| Arc::new(tree_key_with_pub_seed(seed, pub_seed, kind, epoch).build())).clone()
}

/// A vault owner: the main secret and an optional guardian secret.
#[derive(Clone)]
pub struct Owner {
    pub seed: [u8; 32],
    pub guardian_seed: [u8; 32],
}

impl Owner {
    pub fn new(tag: u8) -> Self {
        Self { seed: [tag; 32], guardian_seed: [tag ^ 0xff; 32] }
    }
    pub fn pub_seed(&self) -> [u8; 32] {
        pub_seed_of(&self.seed)
    }
    /// Main tree of `epoch`. Epoch e > 0 trees use a derived secret so each regrow is a really new tree.
    pub fn main(&self, epoch: u32) -> Arc<Tree> {
        let mut s = self.seed;
        s[0] ^= epoch as u8;
        tree(s, self.pub_seed(), KIND_MAIN, epoch)
    }
    pub fn guardian(&self, gepoch: u32) -> Arc<Tree> {
        tree(self.guardian_seed, self.pub_seed(), KIND_GUARDIAN, gepoch)
    }
}

pub struct Env {
    pub svm: LiteSVM,
    pub program: Address,
    pub payer: Keypair,
}

pub fn so_path() -> String {
    format!("{}/../../target/deploy/leaf_vault.so", env!("CARGO_MANIFEST_DIR"))
}

impl Env {
    pub fn new() -> Self {
        Self::with_program(Address::new_unique())
    }

    /// The program deployed at a given address (the client vectors fix it).
    pub fn with_program(program: Address) -> Self {
        let mut svm = LiteSVM::new();
        svm.add_program_from_file(program, so_path())
            .unwrap_or_else(|e| panic!("load {}: {e:?} (run `cargo build-sbf` first)", so_path()));
        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
        let mut env = Self { svm, program, payer };
        env.set_time(NOW);
        env
    }

    pub fn set_time(&mut self, t: i64) {
        let mut c: solana_clock::Clock = self.svm.get_sysvar();
        c.unix_timestamp = t;
        self.svm.set_sysvar(&c);
    }

    pub fn pid(&self) -> Pubkey {
        Pubkey::new_from_array(self.program.to_bytes())
    }

    pub fn vault_address(&self, owner: &Owner) -> Address {
        let id = vault_id(&CLUSTER, &owner.main(0).root(), &owner.pub_seed());
        addr(&Pubkey::find_program_address(&[VAULT_SEED, &id], &self.pid()).0)
    }

    pub fn buffer_address(&self, vault: &Address, relayer: &Address) -> Address {
        addr(&Pubkey::find_program_address(&[BUFFER_SEED, &vault.to_bytes(), &relayer.to_bytes()], &self.pid()).0)
    }

    pub fn create_ix(&self, owner: &Owner) -> Instruction {
        Instruction {
            program_id: self.program,
            accounts: vec![
                AccountMeta::new(self.vault_address(owner), false),
                AccountMeta::new(self.payer.pubkey(), true),
                AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            ],
            data: encode::create(&CLUSTER, &owner.main(0).root(), &owner.pub_seed()),
        }
    }

    /// Create the vault and fund it with `lamports` on top of its rent.
    pub fn create_vault(&mut self, owner: &Owner, lamports: u64) -> Address {
        let ix = self.create_ix(owner);
        self.send(&[ix]).unwrap();
        let v = self.vault_address(owner);
        if lamports > 0 {
            self.svm.airdrop(&v, lamports).unwrap();
        }
        v
    }

    pub fn state(&self, vault: &Address) -> VaultState {
        VaultState::unpack(&self.svm.get_account(vault).unwrap().data).unwrap()
    }

    pub fn balance(&self, a: &Address) -> u64 {
        self.svm.get_balance(a).unwrap_or(0)
    }

    pub fn send(&mut self, ixs: &[Instruction]) -> Result<TransactionMetadata, FailedTransactionMetadata> {
        let payer = self.payer.insecure_clone();
        self.send_with(ixs, &payer, &[])
    }

    pub fn send_with(
        &mut self,
        ixs: &[Instruction],
        fee_payer: &Keypair,
        extra: &[&Keypair],
    ) -> Result<TransactionMetadata, FailedTransactionMetadata> {
        let mut signers: Vec<&Keypair> = vec![fee_payer];
        signers.extend_from_slice(extra);
        let tx =
            Transaction::new_signed_with_payer(ixs, Some(&fee_payer.pubkey()), &signers, self.svm.latest_blockhash());
        let r = self.svm.send_transaction(tx);
        self.svm.expire_blockhash();
        r
    }

    /// The digest the program expects, from the vault's current state.
    pub fn digest_for(&self, vault: &Address, signed: &Signed, action: &Action) -> [u8; 32] {
        let s = self.state(vault);
        let epoch = if action.tree_kind() == KIND_GUARDIAN { s.guardian_epoch } else { s.epoch };
        digest(&CLUSTER, &self.program.to_bytes(), &vault.to_bytes(), epoch, signed, action)
    }

    /// A signed instruction. `accounts` are the action's own accounts (after vault, relayer, buffer slot).
    pub fn signed_ix(
        &self,
        vault: &Address,
        relayer: &Address,
        signed: &Signed,
        proof: Option<&[u8]>,
        args: &Args,
        accounts: Vec<AccountMeta>,
    ) -> Instruction {
        let buffer_slot = if proof.is_some() {
            AccountMeta::new_readonly(self.program, false)
        } else {
            AccountMeta::new(self.buffer_address(vault, relayer), false)
        };
        let mut metas = vec![AccountMeta::new(*vault, false), AccountMeta::new(*relayer, true), buffer_slot];
        metas.extend(accounts);
        Instruction { program_id: self.program, accounts: metas, data: encode::signed(signed, proof, args) }
    }
}

pub trait PubkeyAddr {
    fn pubkey_addr(&self) -> Address;
}
impl PubkeyAddr for Keypair {
    fn pubkey_addr(&self) -> Address {
        self.pubkey()
    }
}

impl Env {
    /// An instruction signed by main leaf `leaf` of the vault's current main tree, relayed by the payer.
    pub fn main_ix(
        &self,
        owner: &Owner,
        vault: &Address,
        leaf: u32,
        action: Action,
        args: Args,
        accounts: Vec<AccountMeta>,
    ) -> Instruction {
        let signed = Signed { leaf, expires_at: LATER, relay_fee: 0 };
        let proof = owner.main(self.state(vault).epoch).prove(leaf, &self.digest_for(vault, &signed, &action));
        self.signed_ix(vault, &self.payer.pubkey(), &signed, Some(&proof), &args, accounts)
    }

    /// An instruction signed by guardian leaf `leaf` of the vault's current guardian tree.
    pub fn guardian_ix(&self, owner: &Owner, vault: &Address, leaf: u32, action: Action, args: Args) -> Instruction {
        let signed = Signed { leaf, expires_at: LATER, relay_fee: 0 };
        let proof =
            owner.guardian(self.state(vault).guardian_epoch).prove(leaf, &self.digest_for(vault, &signed, &action));
        self.signed_ix(vault, &self.payer.pubkey(), &signed, Some(&proof), &args, vec![])
    }

    pub fn regrow_ix(&self, owner: &Owner, vault: &Address, leaf: u32, new_root: [u8; 32]) -> Instruction {
        self.main_ix(owner, vault, leaf, Action::Regrow { new_root }, Args::Regrow { new_root }, vec![])
    }

    pub fn set_guardian_ix(&self, owner: &Owner, vault: &Address, leaf: u32, guardian_root: [u8; 32]) -> Instruction {
        self.main_ix(
            owner,
            vault,
            leaf,
            Action::SetGuardian { guardian_root },
            Args::SetGuardian { guardian_root },
            vec![],
        )
    }

    pub fn propose_ix(&self, owner: &Owner, vault: &Address, leaf: u32, new_root: [u8; 32]) -> Instruction {
        self.guardian_ix(owner, vault, leaf, Action::ProposeRecovery { new_root }, Args::ProposeRecovery { new_root })
    }

    pub fn execute_recovery_ix(&self, vault: &Address) -> Instruction {
        Instruction {
            program_id: self.program,
            accounts: vec![AccountMeta::new(*vault, false)],
            data: encode::execute_recovery(),
        }
    }

    pub fn cancel_ix(&self, owner: &Owner, vault: &Address, leaf: u32) -> Instruction {
        self.main_ix(owner, vault, leaf, Action::CancelRecovery, Args::CancelRecovery, vec![])
    }

    pub fn withdraw_ix(&self, owner: &Owner, vault: &Address, leaf: u32, to: &Address, lamports: u64) -> Instruction {
        self.main_ix(
            owner,
            vault,
            leaf,
            Action::WithdrawSol { recipient: to.to_bytes(), lamports },
            Args::WithdrawSol { lamports },
            vec![AccountMeta::new(*to, false)],
        )
    }
}

/// Wire size of a transaction with these instructions and one signer per required signature.
pub fn tx_size(ixs: &[Instruction], payer: &Address) -> usize {
    let msg = solana_message::Message::new(ixs, Some(payer));
    let sigs = msg.header.num_required_signatures as usize;
    1 + 64 * sigs + msg.serialize().len()
}

/// The classic packet limit, which staged mode must respect.
pub const CLASSIC_TX_LIMIT: usize = 1_232;

impl Env {
    /// StageSig instructions writing `proof` in chunks of `chunk` bytes.
    pub fn stage_ixs(&self, vault: &Address, relayer: &Address, proof: &[u8], chunk: usize) -> Vec<Instruction> {
        proof
            .chunks(chunk)
            .enumerate()
            .map(|(i, c)| Instruction {
                program_id: self.program,
                accounts: vec![
                    AccountMeta::new(self.buffer_address(vault, relayer), false),
                    AccountMeta::new(*relayer, true),
                    AccountMeta::new_readonly(*vault, false),
                    AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
                ],
                data: encode::stage_sig((i * chunk) as u16, c),
            })
            .collect()
    }

    pub fn close_buffer_ix(&self, vault: &Address, relayer: &Address) -> Instruction {
        Instruction {
            program_id: self.program,
            accounts: vec![
                AccountMeta::new(self.buffer_address(vault, relayer), false),
                AccountMeta::new(*relayer, true),
                AccountMeta::new_readonly(*vault, false),
            ],
            data: encode::close_buffer(),
        }
    }
}

/// The custom error code of a failed transaction, if it failed with one.
pub fn custom(r: &Result<TransactionMetadata, FailedTransactionMetadata>) -> Option<u32> {
    match r {
        Err(f) => match &f.err {
            TransactionError::InstructionError(_, InstructionError::Custom(c)) => Some(*c),
            _ => None,
        },
        Ok(_) => None,
    }
}

pub fn ix_error(r: &Result<TransactionMetadata, FailedTransactionMetadata>) -> Option<InstructionError> {
    match r {
        Err(f) => match &f.err {
            TransactionError::InstructionError(_, e) => Some(e.clone()),
            _ => None,
        },
        Ok(_) => None,
    }
}
