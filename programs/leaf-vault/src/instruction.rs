//! Instruction data. Byte 0 is the instruction number; integers are little-endian.
//!
//!   0 Create          cluster (32) | first_root (32) | pub_seed (32)
//!   1..6 signed       leaf u32 | expires_at i64 | relay_fee u64 | mode u8 | [proof 2,528 if mode 0] | args
//!     1 WithdrawSol     lamports u64                    (recipient = account 3)
//!     2 TransferToken   amount u64 | decimals u8        (token program, source, mint, destination = accounts 3..6)
//!     3 Regrow          new_root (32)
//!     4 SetGuardian     guardian_root (32)
//!     5 CancelRecovery  -
//!     6 ProposeRecovery new_root (32)
//!   7 ExecuteRecovery -
//!   8 StageSig        offset u16 | bytes
//!   9 CloseBuffer     -
//!
//! mode 0 carries the signature and path inline; mode 1 reads them from the relayer's signature buffer.

use crate::digest::Signed;
use crate::params::PROOF_BYTES;
use solana_program::program_error::ProgramError;

pub const IX_CREATE: u8 = 0;
pub const IX_WITHDRAW_SOL: u8 = 1;
pub const IX_TRANSFER_TOKEN: u8 = 2;
pub const IX_REGROW: u8 = 3;
pub const IX_SET_GUARDIAN: u8 = 4;
pub const IX_CANCEL_RECOVERY: u8 = 5;
pub const IX_PROPOSE_RECOVERY: u8 = 6;
pub const IX_EXECUTE_RECOVERY: u8 = 7;
pub const IX_STAGE_SIG: u8 = 8;
pub const IX_CLOSE_BUFFER: u8 = 9;

pub const MODE_INLINE: u8 = 0;
pub const MODE_BUFFER: u8 = 1;

/// Where a signed instruction's signature and path come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof<'a> {
    Inline(&'a [u8]),
    Buffer,
}

/// The arguments of a signed action that are not accounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Args {
    WithdrawSol { lamports: u64 },
    TransferToken { amount: u64, decimals: u8 },
    Regrow { new_root: [u8; 32] },
    SetGuardian { guardian_root: [u8; 32] },
    CancelRecovery,
    ProposeRecovery { new_root: [u8; 32] },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultInstruction<'a> {
    Create { cluster: [u8; 32], first_root: [u8; 32], pub_seed: [u8; 32] },
    Signed { signed: Signed, proof: Proof<'a>, args: Args },
    ExecuteRecovery,
    StageSig { offset: u16, bytes: &'a [u8] },
    CloseBuffer,
}

struct Reader<'a> {
    d: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ProgramError> {
        if self.d.len() < n {
            return Err(ProgramError::InvalidInstructionData);
        }
        let (a, b) = self.d.split_at(n);
        self.d = b;
        Ok(a)
    }
    fn arr32(&mut self) -> Result<[u8; 32], ProgramError> {
        Ok(self.take(32)?.try_into().unwrap())
    }
    fn u8(&mut self) -> Result<u8, ProgramError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, ProgramError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, ProgramError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, ProgramError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn i64(&mut self) -> Result<i64, ProgramError> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn end(&self) -> Result<(), ProgramError> {
        if self.d.is_empty() {
            Ok(())
        } else {
            Err(ProgramError::InvalidInstructionData)
        }
    }
}

impl<'a> VaultInstruction<'a> {
    pub fn unpack(data: &'a [u8]) -> Result<Self, ProgramError> {
        let mut r = Reader { d: data };
        let tag = r.u8()?;
        let ix = match tag {
            IX_CREATE => VaultInstruction::Create { cluster: r.arr32()?, first_root: r.arr32()?, pub_seed: r.arr32()? },
            IX_WITHDRAW_SOL..=IX_PROPOSE_RECOVERY => {
                let signed = Signed { leaf: r.u32()?, expires_at: r.i64()?, relay_fee: r.u64()? };
                let proof = match r.u8()? {
                    MODE_INLINE => Proof::Inline(r.take(PROOF_BYTES)?),
                    MODE_BUFFER => Proof::Buffer,
                    _ => return Err(ProgramError::InvalidInstructionData),
                };
                let args = match tag {
                    IX_WITHDRAW_SOL => Args::WithdrawSol { lamports: r.u64()? },
                    IX_TRANSFER_TOKEN => Args::TransferToken { amount: r.u64()?, decimals: r.u8()? },
                    IX_REGROW => Args::Regrow { new_root: r.arr32()? },
                    IX_SET_GUARDIAN => Args::SetGuardian { guardian_root: r.arr32()? },
                    IX_CANCEL_RECOVERY => Args::CancelRecovery,
                    _ => Args::ProposeRecovery { new_root: r.arr32()? },
                };
                VaultInstruction::Signed { signed, proof, args }
            }
            IX_EXECUTE_RECOVERY => VaultInstruction::ExecuteRecovery,
            IX_STAGE_SIG => {
                let offset = r.u16()?;
                let bytes = r.d;
                r.d = &[];
                VaultInstruction::StageSig { offset, bytes }
            }
            IX_CLOSE_BUFFER => VaultInstruction::CloseBuffer,
            _ => return Err(ProgramError::InvalidInstructionData),
        };
        r.end()?;
        Ok(ix)
    }
}

impl Args {
    pub fn tag(&self) -> u8 {
        match self {
            Args::WithdrawSol { .. } => IX_WITHDRAW_SOL,
            Args::TransferToken { .. } => IX_TRANSFER_TOKEN,
            Args::Regrow { .. } => IX_REGROW,
            Args::SetGuardian { .. } => IX_SET_GUARDIAN,
            Args::CancelRecovery => IX_CANCEL_RECOVERY,
            Args::ProposeRecovery { .. } => IX_PROPOSE_RECOVERY,
        }
    }
}

/// Encoders, for clients and tests (not compiled into the program).
#[cfg(not(target_os = "solana"))]
pub mod encode {
    use super::*;

    pub fn create(cluster: &[u8; 32], first_root: &[u8; 32], pub_seed: &[u8; 32]) -> Vec<u8> {
        let mut d = vec![IX_CREATE];
        d.extend_from_slice(cluster);
        d.extend_from_slice(first_root);
        d.extend_from_slice(pub_seed);
        d
    }

    /// A signed instruction. `proof` = Some(signature || path) for inline mode, None to use the buffer.
    pub fn signed(signed: &Signed, proof: Option<&[u8]>, args: &Args) -> Vec<u8> {
        let mut d = vec![args.tag()];
        d.extend_from_slice(&signed.leaf.to_le_bytes());
        d.extend_from_slice(&signed.expires_at.to_le_bytes());
        d.extend_from_slice(&signed.relay_fee.to_le_bytes());
        match proof {
            Some(p) => {
                assert_eq!(p.len(), PROOF_BYTES);
                d.push(MODE_INLINE);
                d.extend_from_slice(p);
            }
            None => d.push(MODE_BUFFER),
        }
        match args {
            Args::WithdrawSol { lamports } => d.extend_from_slice(&lamports.to_le_bytes()),
            Args::TransferToken { amount, decimals } => {
                d.extend_from_slice(&amount.to_le_bytes());
                d.push(*decimals);
            }
            Args::Regrow { new_root: x }
            | Args::SetGuardian { guardian_root: x }
            | Args::ProposeRecovery { new_root: x } => d.extend_from_slice(x),
            Args::CancelRecovery => {}
        }
        d
    }

    pub fn execute_recovery() -> Vec<u8> {
        vec![IX_EXECUTE_RECOVERY]
    }

    pub fn stage_sig(offset: u16, bytes: &[u8]) -> Vec<u8> {
        let mut d = vec![IX_STAGE_SIG];
        d.extend_from_slice(&offset.to_le_bytes());
        d.extend_from_slice(bytes);
        d
    }

    pub fn close_buffer() -> Vec<u8> {
        vec![IX_CLOSE_BUFFER]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Signed = Signed { leaf: 4080, expires_at: -1, relay_fee: 99 };

    #[test]
    fn create_round_trip() {
        let d = encode::create(&[1; 32], &[2; 32], &[3; 32]);
        assert_eq!(d.len(), 97);
        assert_eq!(
            VaultInstruction::unpack(&d).unwrap(),
            VaultInstruction::Create { cluster: [1; 32], first_root: [2; 32], pub_seed: [3; 32] }
        );
    }

    #[test]
    fn signed_round_trips_inline_and_buffered() {
        let proof: Vec<u8> = (0..PROOF_BYTES).map(|i| i as u8).collect();
        let all = [
            Args::WithdrawSol { lamports: 5 },
            Args::TransferToken { amount: 6, decimals: 9 },
            Args::Regrow { new_root: [7; 32] },
            Args::SetGuardian { guardian_root: [0; 32] },
            Args::CancelRecovery,
            Args::ProposeRecovery { new_root: [8; 32] },
        ];
        for args in all {
            let d = encode::signed(&S, Some(&proof), &args);
            match VaultInstruction::unpack(&d).unwrap() {
                VaultInstruction::Signed { signed, proof: Proof::Inline(p), args: a } => {
                    assert_eq!((signed, a), (S, args));
                    assert_eq!(p, &proof[..]);
                }
                other => panic!("{other:?}"),
            }
            let d = encode::signed(&S, None, &args);
            assert_eq!(
                VaultInstruction::unpack(&d).unwrap(),
                VaultInstruction::Signed { signed: S, proof: Proof::Buffer, args }
            );
        }
    }

    #[test]
    fn short_long_and_unknown_data_are_rejected() {
        let d = encode::signed(&S, None, &Args::WithdrawSol { lamports: 1 });
        assert!(VaultInstruction::unpack(&d[..d.len() - 1]).is_err());
        let mut long = d.clone();
        long.push(0);
        assert!(VaultInstruction::unpack(&long).is_err());
        let mut bad_mode = d.clone();
        bad_mode[21] = 2;
        assert!(VaultInstruction::unpack(&bad_mode).is_err());
        assert!(VaultInstruction::unpack(&[]).is_err());
        assert!(VaultInstruction::unpack(&[10]).is_err());
        assert!(VaultInstruction::unpack(&[IX_EXECUTE_RECOVERY, 0]).is_err());
    }

    #[test]
    fn stage_sig_takes_the_rest() {
        let d = encode::stage_sig(900, &[1, 2, 3]);
        assert_eq!(
            VaultInstruction::unpack(&d).unwrap(),
            VaultInstruction::StageSig { offset: 900, bytes: &[1, 2, 3] }
        );
        assert_eq!(VaultInstruction::unpack(&encode::close_buffer()).unwrap(), VaultInstruction::CloseBuffer);
        assert_eq!(VaultInstruction::unpack(&encode::execute_recovery()).unwrap(), VaultInstruction::ExecuteRecovery);
    }
}
