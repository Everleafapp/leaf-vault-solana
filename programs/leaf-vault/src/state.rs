//! Account layouts: the vault (state + SOL) and the relayer's signature buffer. Fixed sizes, little-endian.

use crate::hash::keccak;
use crate::params::{PROOF_BYTES, RESERVED_START};
use solana_program::program_error::ProgramError;

pub const VAULT_DISCRIMINATOR: [u8; 8] = *b"LEAFVLT1";
pub const BUFFER_DISCRIMINATOR: [u8; 8] = *b"LEAFSIG1";
pub const VAULT_VERSION: u8 = 1;
pub const VAULT_SIZE: usize = 240;
/// Signature buffer: discriminator (8) | bump (1) | zero (7) | signature and path (2,528).
pub const BUFFER_HEADER: usize = 16;
pub const BUFFER_SIZE: usize = BUFFER_HEADER + PROOF_BYTES;

pub const VAULT_SEED: &[u8] = b"vault";
pub const BUFFER_SEED: &[u8] = b"sig";
pub const VAULT_ID_LABEL: &[u8] = b"everleaf/leaf-vault-solana/v1/vault";

/// vault_id = keccak256("everleaf/leaf-vault-solana/v1/vault" || cluster || first_root || pub_seed): the vault PDA's
/// seed. The first root is part of the address, so nobody can create the address with another tree.
pub fn vault_id(cluster: &[u8; 32], first_root: &[u8; 32], pub_seed: &[u8; 32]) -> [u8; 32] {
    keccak(&[VAULT_ID_LABEL, cluster, first_root, pub_seed])
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultState {
    pub bump: u8,
    pub vault_id: [u8; 32],
    pub cluster: [u8; 32],
    pub pub_seed: [u8; 32],
    pub root: [u8; 32],
    pub guardian_root: [u8; 32],
    pub pending_root: [u8; 32],
    pub recovery_ready_at: i64,
    pub epoch: u32,
    pub next_leaf: u32,
    pub next_reserved: u32,
    pub guardian_epoch: u32,
    pub next_guardian_leaf: u32,
}

// Offsets of each field in the 240-byte account.
const O_VERSION: usize = 8;
const O_BUMP: usize = 9;
const O_VAULT_ID: usize = 16;
const O_CLUSTER: usize = 48;
const O_PUB_SEED: usize = 80;
const O_ROOT: usize = 112;
const O_GUARDIAN_ROOT: usize = 144;
const O_PENDING_ROOT: usize = 176;
const O_READY_AT: usize = 208;
const O_EPOCH: usize = 216;
const O_NEXT_LEAF: usize = 220;
const O_NEXT_RESERVED: usize = 224;
const O_GUARDIAN_EPOCH: usize = 228;
const O_NEXT_GUARDIAN_LEAF: usize = 232;

fn arr32(d: &[u8], o: usize) -> [u8; 32] {
    d[o..o + 32].try_into().unwrap()
}
fn u32_at(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(d[o..o + 4].try_into().unwrap())
}

impl VaultState {
    /// A fresh vault: epoch 0, all counters at their start.
    pub fn new(bump: u8, vault_id: [u8; 32], cluster: [u8; 32], first_root: [u8; 32], pub_seed: [u8; 32]) -> Self {
        Self { bump, vault_id, cluster, pub_seed, root: first_root, next_reserved: RESERVED_START, ..Self::default() }
    }

    pub fn unpack(d: &[u8]) -> Result<Self, ProgramError> {
        if d.len() != VAULT_SIZE || d[..8] != VAULT_DISCRIMINATOR || d[O_VERSION] != VAULT_VERSION {
            return Err(ProgramError::InvalidAccountData);
        }
        Ok(Self {
            bump: d[O_BUMP],
            vault_id: arr32(d, O_VAULT_ID),
            cluster: arr32(d, O_CLUSTER),
            pub_seed: arr32(d, O_PUB_SEED),
            root: arr32(d, O_ROOT),
            guardian_root: arr32(d, O_GUARDIAN_ROOT),
            pending_root: arr32(d, O_PENDING_ROOT),
            recovery_ready_at: i64::from_le_bytes(d[O_READY_AT..O_READY_AT + 8].try_into().unwrap()),
            epoch: u32_at(d, O_EPOCH),
            next_leaf: u32_at(d, O_NEXT_LEAF),
            next_reserved: u32_at(d, O_NEXT_RESERVED),
            guardian_epoch: u32_at(d, O_GUARDIAN_EPOCH),
            next_guardian_leaf: u32_at(d, O_NEXT_GUARDIAN_LEAF),
        })
    }

    pub fn pack(&self, d: &mut [u8]) -> Result<(), ProgramError> {
        if d.len() != VAULT_SIZE {
            return Err(ProgramError::InvalidAccountData);
        }
        d.fill(0);
        d[..8].copy_from_slice(&VAULT_DISCRIMINATOR);
        d[O_VERSION] = VAULT_VERSION;
        d[O_BUMP] = self.bump;
        d[O_VAULT_ID..O_VAULT_ID + 32].copy_from_slice(&self.vault_id);
        d[O_CLUSTER..O_CLUSTER + 32].copy_from_slice(&self.cluster);
        d[O_PUB_SEED..O_PUB_SEED + 32].copy_from_slice(&self.pub_seed);
        d[O_ROOT..O_ROOT + 32].copy_from_slice(&self.root);
        d[O_GUARDIAN_ROOT..O_GUARDIAN_ROOT + 32].copy_from_slice(&self.guardian_root);
        d[O_PENDING_ROOT..O_PENDING_ROOT + 32].copy_from_slice(&self.pending_root);
        d[O_READY_AT..O_READY_AT + 8].copy_from_slice(&self.recovery_ready_at.to_le_bytes());
        d[O_EPOCH..O_EPOCH + 4].copy_from_slice(&self.epoch.to_le_bytes());
        d[O_NEXT_LEAF..O_NEXT_LEAF + 4].copy_from_slice(&self.next_leaf.to_le_bytes());
        d[O_NEXT_RESERVED..O_NEXT_RESERVED + 4].copy_from_slice(&self.next_reserved.to_le_bytes());
        d[O_GUARDIAN_EPOCH..O_GUARDIAN_EPOCH + 4].copy_from_slice(&self.guardian_epoch.to_le_bytes());
        d[O_NEXT_GUARDIAN_LEAF..O_NEXT_GUARDIAN_LEAF + 4].copy_from_slice(&self.next_guardian_leaf.to_le_bytes());
        Ok(())
    }

    /// Install a new main tree: epoch + 1, both counters back to their start.
    pub fn rotate(&mut self, new_root: [u8; 32]) {
        self.root = new_root;
        self.epoch += 1;
        self.next_leaf = 0;
        self.next_reserved = RESERVED_START;
    }

    /// Drop any root the guardian proposed. Returns true if one was pending.
    pub fn clear_pending(&mut self) -> bool {
        let was = self.pending_root != [0u8; 32];
        self.pending_root = [0u8; 32];
        self.recovery_ready_at = 0;
        was
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> VaultState {
        VaultState {
            bump: 254,
            vault_id: [1; 32],
            cluster: [2; 32],
            pub_seed: [3; 32],
            root: [4; 32],
            guardian_root: [5; 32],
            pending_root: [6; 32],
            recovery_ready_at: -7,
            epoch: 8,
            next_leaf: 9,
            next_reserved: 4090,
            guardian_epoch: 11,
            next_guardian_leaf: 12,
        }
    }

    #[test]
    fn pack_unpack_round_trip() {
        let s = sample();
        let mut d = [0xffu8; VAULT_SIZE];
        s.pack(&mut d).unwrap();
        assert_eq!(&d[..8], b"LEAFVLT1");
        assert_eq!(VaultState::unpack(&d).unwrap(), s);
        // Padding stays zero.
        assert!(d[10..16].iter().chain(&d[236..240]).all(|&x| x == 0));
    }

    #[test]
    fn unpack_rejects_wrong_size_tag_or_version() {
        let mut d = [0u8; VAULT_SIZE];
        sample().pack(&mut d).unwrap();
        assert!(VaultState::unpack(&d[..239]).is_err());
        let mut bad = d;
        bad[0] = b'X';
        assert!(VaultState::unpack(&bad).is_err());
        let mut bad = d;
        bad[8] = 2;
        assert!(VaultState::unpack(&bad).is_err());
        assert!(VaultState::unpack(&[0u8; VAULT_SIZE]).is_err());
    }

    #[test]
    fn new_rotate_and_clear_pending() {
        let mut s = VaultState::new(1, [1; 32], [2; 32], [3; 32], [4; 32]);
        assert_eq!((s.epoch, s.next_leaf, s.next_reserved), (0, 0, 4080));
        s.next_leaf = 10;
        s.next_reserved = 4085;
        s.rotate([9; 32]);
        assert_eq!((s.root, s.epoch, s.next_leaf, s.next_reserved), ([9; 32], 1, 0, 4080));
        assert!(!s.clear_pending());
        s.pending_root = [7; 32];
        s.recovery_ready_at = 100;
        assert!(s.clear_pending());
        assert_eq!((s.pending_root, s.recovery_ready_at), ([0; 32], 0));
    }

    #[test]
    fn vault_id_binds_every_input() {
        let base = vault_id(&[1; 32], &[2; 32], &[3; 32]);
        assert_ne!(base, vault_id(&[9; 32], &[2; 32], &[3; 32]));
        assert_ne!(base, vault_id(&[1; 32], &[9; 32], &[3; 32]));
        assert_ne!(base, vault_id(&[1; 32], &[2; 32], &[9; 32]));
    }
}
