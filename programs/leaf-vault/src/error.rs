//! Program errors, returned as `ProgramError::Custom(code)`. Codes are stable: clients match on them.

use solana_program::program_error::ProgramError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum VaultError {
    /// The vault account is not this program's vault PDA for its stored id, or not initialised.
    InvalidVault = 0,
    /// Create: the vault already exists.
    AlreadyInitialized = 1,
    /// A root must not be zero.
    ZeroRoot = 2,
    /// The action's expiry has passed.
    Expired = 3,
    /// The leaf index is 4096 or more.
    LeafOutOfRange = 4,
    /// The leaf is below its region's counter: already used or skipped.
    LeafUsed = 5,
    /// The signature does not recover the stored root for this digest.
    BadSignature = 6,
    /// A reserved leaf (4080..4095) signed something other than Regrow, SetGuardian or CancelRecovery.
    ReservedLeafAction = 7,
    /// ProposeRecovery without a guardian.
    NoGuardian = 8,
    /// ExecuteRecovery or CancelRecovery with nothing pending.
    NoPendingRecovery = 9,
    /// ExecuteRecovery before the delay has passed.
    RecoveryNotReady = 10,
    /// The vault would drop below its rent-exempt minimum.
    InsufficientFunds = 11,
    /// The token program is neither SPL Token nor Token-2022.
    InvalidTokenProgram = 12,
    /// The signature buffer is not the relayer's buffer for this vault.
    InvalidBuffer = 13,
    /// StageSig wrote past the end of the buffer.
    BufferOverflow = 14,
    /// The recipient may not be the vault itself.
    InvalidRecipient = 15,
}

impl From<VaultError> for ProgramError {
    fn from(e: VaultError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable() {
        assert_eq!(ProgramError::from(VaultError::InvalidVault), ProgramError::Custom(0));
        assert_eq!(ProgramError::from(VaultError::BadSignature), ProgramError::Custom(6));
        assert_eq!(ProgramError::from(VaultError::InvalidRecipient), ProgramError::Custom(15));
    }
}
