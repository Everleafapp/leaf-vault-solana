//! What a one-time key signs. Every digest is domain-separated for Solana and binds the declared cluster, the
//! program, the vault, the tree (kind, epoch), the leaf, an expiry, the relayer fee and the exact action:
//!
//!   keccak256(DOMAIN || action u8 || cluster || program_id || vault || kind u8 || epoch u32 || leaf u32
//!             || expires_at i64 || relay_fee u64 || payload)                       integers little-endian
//!
//! DOMAIN = keccak256("everleaf/leaf-vault-solana/v1"). The EVM vault signs abi-encoded data under other tags, so no
//! digest is valid on both.

use crate::hash::keccak;
use crate::params::{KIND_GUARDIAN, KIND_MAIN};

pub const DOMAIN_LABEL: &[u8] = b"everleaf/leaf-vault-solana/v1";
/// keccak256(DOMAIN_LABEL), checked by a test.
pub const DOMAIN: [u8; 32] = [
    0x1e, 0xbd, 0x90, 0x1a, 0x22, 0x58, 0x4e, 0x51, 0x07, 0xf1, 0x3a, 0xb3, 0x49, 0xde, 0xec, 0xe3, 0x7f, 0xed, 0x37,
    0xd8, 0x29, 0x0b, 0x00, 0x4f, 0xf7, 0xd6, 0xeb, 0xb2, 0xc9, 0x70, 0xb2, 0x86,
];

pub const ACTION_WITHDRAW_SOL: u8 = 1;
pub const ACTION_TRANSFER_TOKEN: u8 = 2;
pub const ACTION_REGROW: u8 = 3;
pub const ACTION_SET_GUARDIAN: u8 = 4;
pub const ACTION_CANCEL_RECOVERY: u8 = 5;
pub const ACTION_PROPOSE_RECOVERY: u8 = 6;

/// A signed action and its payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    WithdrawSol { recipient: [u8; 32], lamports: u64 },
    TransferToken { token_program: [u8; 32], mint: [u8; 32], destination: [u8; 32], amount: u64, decimals: u8 },
    Regrow { new_root: [u8; 32] },
    SetGuardian { guardian_root: [u8; 32] },
    CancelRecovery,
    ProposeRecovery { new_root: [u8; 32] },
}

impl Action {
    pub fn tag(&self) -> u8 {
        match self {
            Action::WithdrawSol { .. } => ACTION_WITHDRAW_SOL,
            Action::TransferToken { .. } => ACTION_TRANSFER_TOKEN,
            Action::Regrow { .. } => ACTION_REGROW,
            Action::SetGuardian { .. } => ACTION_SET_GUARDIAN,
            Action::CancelRecovery => ACTION_CANCEL_RECOVERY,
            Action::ProposeRecovery { .. } => ACTION_PROPOSE_RECOVERY,
        }
    }

    /// Which tree signs it: the guardian tree for ProposeRecovery, the main tree for everything else.
    pub fn tree_kind(&self) -> u8 {
        if matches!(self, Action::ProposeRecovery { .. }) {
            KIND_GUARDIAN
        } else {
            KIND_MAIN
        }
    }

    /// Management actions are the only ones a reserved main leaf (4080..4095) may sign.
    pub fn is_management(&self) -> bool {
        matches!(self, Action::Regrow { .. } | Action::SetGuardian { .. } | Action::CancelRecovery)
    }

    fn write_payload(&self, w: &mut Writer) {
        match self {
            Action::WithdrawSol { recipient, lamports } => {
                w.put(recipient);
                w.put(&lamports.to_le_bytes());
            }
            Action::TransferToken { token_program, mint, destination, amount, decimals } => {
                w.put(token_program);
                w.put(mint);
                w.put(destination);
                w.put(&amount.to_le_bytes());
                w.put(&[*decimals]);
            }
            Action::Regrow { new_root } | Action::ProposeRecovery { new_root } => w.put(new_root),
            Action::SetGuardian { guardian_root } => w.put(guardian_root),
            Action::CancelRecovery => {}
        }
    }
}

/// The fields every signed instruction carries besides the action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signed {
    pub leaf: u32,
    pub expires_at: i64,
    pub relay_fee: u64,
}

struct Writer {
    buf: [u8; 320],
    len: usize,
}

impl Writer {
    fn put(&mut self, b: &[u8]) {
        self.buf[self.len..self.len + b.len()].copy_from_slice(b);
        self.len += b.len();
    }
}

/// The bytes that are hashed into the digest (exposed for clients and tests).
pub fn preimage(
    cluster: &[u8; 32],
    program_id: &[u8; 32],
    vault: &[u8; 32],
    epoch: u32,
    signed: &Signed,
    action: &Action,
) -> Vec<u8> {
    let w = write(cluster, program_id, vault, epoch, signed, action);
    w.buf[..w.len].to_vec()
}

fn write(
    cluster: &[u8; 32],
    program_id: &[u8; 32],
    vault: &[u8; 32],
    epoch: u32,
    signed: &Signed,
    action: &Action,
) -> Writer {
    let mut w = Writer { buf: [0u8; 320], len: 0 };
    w.put(&DOMAIN);
    w.put(&[action.tag()]);
    w.put(cluster);
    w.put(program_id);
    w.put(vault);
    w.put(&[action.tree_kind()]);
    w.put(&epoch.to_le_bytes());
    w.put(&signed.leaf.to_le_bytes());
    w.put(&signed.expires_at.to_le_bytes());
    w.put(&signed.relay_fee.to_le_bytes());
    action.write_payload(&mut w);
    w
}

/// The digest a leaf of tree (action.tree_kind(), epoch) signs. `epoch` is the main epoch, or the guardian epoch for
/// ProposeRecovery.
pub fn digest(
    cluster: &[u8; 32],
    program_id: &[u8; 32],
    vault: &[u8; 32],
    epoch: u32,
    signed: &Signed,
    action: &Action,
) -> [u8; 32] {
    let w = write(cluster, program_id, vault, epoch, signed, action);
    keccak(&[&w.buf[..w.len]])
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Signed = Signed { leaf: 7, expires_at: 1_900_000_000, relay_fee: 5_000 };

    fn all_actions() -> Vec<Action> {
        vec![
            Action::WithdrawSol { recipient: [1; 32], lamports: 2 },
            Action::TransferToken {
                token_program: [3; 32],
                mint: [4; 32],
                destination: [5; 32],
                amount: 6,
                decimals: 7,
            },
            Action::Regrow { new_root: [8; 32] },
            Action::SetGuardian { guardian_root: [8; 32] },
            Action::CancelRecovery,
            Action::ProposeRecovery { new_root: [8; 32] },
        ]
    }

    #[test]
    fn domain_is_the_hash_of_its_label() {
        assert_eq!(keccak(&[DOMAIN_LABEL]), DOMAIN);
    }

    #[test]
    fn preimage_layout() {
        let a = Action::WithdrawSol { recipient: [0xaa; 32], lamports: 0x0102 };
        let p = preimage(&[0xc1; 32], &[0xd2; 32], &[0xe3; 32], 3, &S, &a);
        assert_eq!(p.len(), 32 + 1 + 96 + 1 + 4 + 4 + 8 + 8 + 40);
        assert_eq!(&p[..32], &DOMAIN);
        assert_eq!(p[32], ACTION_WITHDRAW_SOL);
        assert_eq!(&p[33..65], &[0xc1; 32]);
        assert_eq!(&p[65..97], &[0xd2; 32]);
        assert_eq!(&p[97..129], &[0xe3; 32]);
        assert_eq!(p[129], KIND_MAIN);
        assert_eq!(&p[130..134], &3u32.to_le_bytes());
        assert_eq!(&p[134..138], &7u32.to_le_bytes());
        assert_eq!(&p[138..146], &1_900_000_000i64.to_le_bytes());
        assert_eq!(&p[146..154], &5_000u64.to_le_bytes());
        assert_eq!(&p[154..186], &[0xaa; 32]);
        assert_eq!(&p[186..194], &0x0102u64.to_le_bytes());
        assert_eq!(digest(&[0xc1; 32], &[0xd2; 32], &[0xe3; 32], 3, &S, &a), keccak(&[&p]));
    }

    #[test]
    fn every_field_changes_the_digest() {
        let base = |a: &Action| digest(&[1; 32], &[2; 32], &[3; 32], 0, &S, a);
        let mut seen = std::collections::HashSet::new();
        for a in all_actions() {
            let d = base(&a);
            assert!(seen.insert(d), "actions with equal payload bytes must still differ by tag");
            assert_ne!(d, digest(&[9; 32], &[2; 32], &[3; 32], 0, &S, &a));
            assert_ne!(d, digest(&[1; 32], &[9; 32], &[3; 32], 0, &S, &a));
            assert_ne!(d, digest(&[1; 32], &[2; 32], &[9; 32], 0, &S, &a));
            assert_ne!(d, digest(&[1; 32], &[2; 32], &[3; 32], 1, &S, &a));
            for s in [Signed { leaf: 8, ..S }, Signed { expires_at: 1, ..S }, Signed { relay_fee: 0, ..S }] {
                assert_ne!(d, digest(&[1; 32], &[2; 32], &[3; 32], 0, &s, &a));
            }
        }
    }

    #[test]
    fn kinds_and_management() {
        for a in all_actions() {
            let guardian = matches!(a, Action::ProposeRecovery { .. });
            assert_eq!(a.tree_kind(), if guardian { KIND_GUARDIAN } else { KIND_MAIN });
        }
        assert!(Action::Regrow { new_root: [0; 32] }.is_management());
        assert!(Action::CancelRecovery.is_management());
        assert!(!Action::WithdrawSol { recipient: [0; 32], lamports: 0 }.is_management());
        assert!(!Action::ProposeRecovery { new_root: [0; 32] }.is_management());
    }
}
