//! Instruction handlers.

use crate::digest::{digest, Action, Signed};
use crate::error::VaultError;
use crate::instruction::{Args, Proof, VaultInstruction};
use crate::params::{KIND_MAIN, LEAVES, PROOF_BYTES, RECOVERY_DELAY_SECONDS, RESERVED_START};
use crate::state::{
    vault_id, VaultState, BUFFER_DISCRIMINATOR, BUFFER_HEADER, BUFFER_SEED, BUFFER_SIZE, VAULT_SEED, VAULT_SIZE,
};
use crate::wots::verify;
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint::ProgramResult,
    instruction::{AccountMeta, Instruction},
    program::invoke_signed,
    program_error::ProgramError,
    pubkey,
    pubkey::Pubkey,
    sysvar::{clock::Clock, rent::Rent, Sysvar},
};
use solana_system_interface::{instruction as system_instruction, program as system_program};

/// SPL Token and Token-2022: the only token programs the vault signs for.
pub const TOKEN_PROGRAM: Pubkey = pubkey!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
pub const TOKEN_2022_PROGRAM: Pubkey = pubkey!("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");

pub fn process(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    match VaultInstruction::unpack(data)? {
        VaultInstruction::Create { cluster, first_root, pub_seed } => {
            create(program_id, accounts, cluster, first_root, pub_seed)
        }
        VaultInstruction::Signed { signed, proof, args } => signed_action(program_id, accounts, signed, proof, args),
        VaultInstruction::ExecuteRecovery => execute_recovery(program_id, accounts),
        VaultInstruction::StageSig { offset, bytes } => stage_sig(program_id, accounts, offset, bytes),
        VaultInstruction::CloseBuffer => close_buffer(program_id, accounts),
    }
}

/// Create the vault PDA for (cluster, first_root, pub_seed). Anyone may call; the payer pays any rent shortfall.
/// The address may already hold lamports (deposits made before the vault existed).
fn create(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    cluster: [u8; 32],
    first_root: [u8; 32],
    pub_seed: [u8; 32],
) -> ProgramResult {
    let it = &mut accounts.iter();
    let vault = next_account_info(it)?;
    let payer = next_account_info(it)?;
    let system = next_account_info(it)?;
    if !payer.is_signer || !payer.is_writable || !vault.is_writable {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if *system.key != system_program::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    if first_root == [0u8; 32] {
        return Err(VaultError::ZeroRoot.into());
    }
    let id = vault_id(&cluster, &first_root, &pub_seed);
    let (pda, bump) = Pubkey::find_program_address(&[VAULT_SEED, &id], program_id);
    if *vault.key != pda {
        return Err(VaultError::InvalidVault.into());
    }
    if vault.owner == program_id {
        return Err(VaultError::AlreadyInitialized.into());
    }
    create_pda(program_id, payer, vault, system, VAULT_SIZE, &[VAULT_SEED, &id, &[bump]])?;
    VaultState::new(bump, id, cluster, first_root, pub_seed).pack(&mut vault.try_borrow_mut_data()?)
}

/// Create a program-owned PDA of `size` bytes, coping with an address that already holds lamports (where
/// `create_account` would fail): top up to rent exemption, allocate, assign.
pub(crate) fn create_pda<'a>(
    program_id: &Pubkey,
    payer: &AccountInfo<'a>,
    target: &AccountInfo<'a>,
    system: &AccountInfo<'a>,
    size: usize,
    seeds: &[&[u8]],
) -> ProgramResult {
    let rent = Rent::get()?.minimum_balance(size);
    let have = target.lamports();
    if have == 0 {
        let ix = system_instruction::create_account(payer.key, target.key, rent, size as u64, program_id);
        return invoke_signed(&ix, &[payer.clone(), target.clone(), system.clone()], &[seeds]);
    }
    if *target.owner != system_program::ID || !target.data_is_empty() {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    if have < rent {
        let ix = system_instruction::transfer(payer.key, target.key, rent - have);
        solana_program::program::invoke(&ix, &[payer.clone(), target.clone(), system.clone()])?;
    }
    invoke_signed(&system_instruction::allocate(target.key, size as u64), &[target.clone(), system.clone()], &[seeds])?;
    invoke_signed(&system_instruction::assign(target.key, program_id), &[target.clone(), system.clone()], &[seeds])
}

/// Install the guardian's proposed root once the delay has passed. Anyone may call: the root was signed.
fn execute_recovery(program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let vault = next_account_info(&mut accounts.iter())?;
    let mut state = load_vault(program_id, vault)?;
    if state.pending_root == [0u8; 32] {
        return Err(VaultError::NoPendingRecovery.into());
    }
    if Clock::get()?.unix_timestamp < state.recovery_ready_at {
        return Err(VaultError::RecoveryNotReady.into());
    }
    let new_root = state.pending_root;
    state.clear_pending();
    state.rotate(new_root);
    state.pack(&mut vault.try_borrow_mut_data()?)
}

/// A signed action (instructions 1..6): check the leaf, verify the one-time signature over the action's digest,
/// spend the leaf, apply the action, pay the relayer.
fn signed_action(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    signed: Signed,
    proof: Proof,
    args: Args,
) -> ProgramResult {
    let it = &mut accounts.iter();
    let vault = next_account_info(it)?;
    let relayer = next_account_info(it)?;
    let buffer = next_account_info(it)?;
    if !relayer.is_signer || !relayer.is_writable {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let mut state = load_vault(program_id, vault)?;
    let now = Clock::get()?.unix_timestamp;
    if now > signed.expires_at {
        return Err(VaultError::Expired.into());
    }

    let action = match args {
        Args::WithdrawSol { lamports } => {
            let recipient = next_account_info(it)?;
            Action::WithdrawSol { recipient: recipient.key.to_bytes(), lamports }
        }
        Args::TransferToken { amount, decimals } => {
            let token_program = next_account_info(it)?;
            let _source = next_account_info(it)?;
            let mint = next_account_info(it)?;
            let destination = next_account_info(it)?;
            if *token_program.key != TOKEN_PROGRAM && *token_program.key != TOKEN_2022_PROGRAM {
                return Err(VaultError::InvalidTokenProgram.into());
            }
            Action::TransferToken {
                token_program: token_program.key.to_bytes(),
                mint: mint.key.to_bytes(),
                destination: destination.key.to_bytes(),
                amount,
                decimals,
            }
        }
        Args::Regrow { new_root } => Action::Regrow { new_root },
        Args::SetGuardian { guardian_root } => Action::SetGuardian { guardian_root },
        Args::ProposeRecovery { new_root } => Action::ProposeRecovery { new_root },
        Args::CancelRecovery => Action::CancelRecovery,
    };

    // Which tree, and is this leaf still unused?
    let leaf = signed.leaf;
    if leaf >= LEAVES {
        return Err(VaultError::LeafOutOfRange.into());
    }
    let (root, epoch) = if action.tree_kind() == KIND_MAIN {
        let reserved = leaf >= RESERVED_START;
        if reserved && !action.is_management() {
            return Err(VaultError::ReservedLeafAction.into());
        }
        if leaf < if reserved { state.next_reserved } else { state.next_leaf } {
            return Err(VaultError::LeafUsed.into());
        }
        (state.root, state.epoch)
    } else {
        if state.guardian_root == [0u8; 32] {
            return Err(VaultError::NoGuardian.into());
        }
        if leaf < state.next_guardian_leaf {
            return Err(VaultError::LeafUsed.into());
        }
        (state.guardian_root, state.guardian_epoch)
    };

    let d = digest(&state.cluster, &program_id.to_bytes(), &vault.key.to_bytes(), epoch, &signed, &action);
    let ok = match proof {
        Proof::Inline(p) => verify(p, &d, &root, &state.pub_seed, action.tree_kind(), epoch, leaf),
        Proof::Buffer => {
            check_buffer(program_id, buffer, vault, relayer)?;
            let data = buffer.try_borrow_data()?;
            verify(&data[BUFFER_HEADER..], &d, &root, &state.pub_seed, action.tree_kind(), epoch, leaf)
        }
    };
    if !ok {
        return Err(VaultError::BadSignature.into());
    }

    // Spend the leaf before anything else happens.
    if action.tree_kind() == KIND_MAIN {
        if leaf >= RESERVED_START {
            state.next_reserved = leaf + 1;
        } else {
            state.next_leaf = leaf + 1;
        }
    } else {
        state.next_guardian_leaf = leaf + 1;
    }

    let floor = Rent::get()?.minimum_balance(VAULT_SIZE);
    match action {
        Action::WithdrawSol { lamports, .. } => {
            let recipient = &accounts[3];
            if recipient.key == vault.key {
                return Err(VaultError::InvalidRecipient.into());
            }
            move_lamports(vault, recipient, lamports, floor)?;
        }
        Action::TransferToken { .. } => {}
        Action::Regrow { new_root } => {
            if new_root == [0u8; 32] {
                return Err(VaultError::ZeroRoot.into());
            }
            state.clear_pending();
            state.rotate(new_root);
        }
        Action::SetGuardian { guardian_root } => {
            // Set, replace or remove (zero) the guardian tree. Its trees are built for the new guardian epoch.
            state.clear_pending();
            state.guardian_root = guardian_root;
            state.guardian_epoch += 1;
            state.next_guardian_leaf = 0;
        }
        Action::ProposeRecovery { new_root } => {
            // A new proposal replaces any pending one and restarts the delay.
            if new_root == [0u8; 32] {
                return Err(VaultError::ZeroRoot.into());
            }
            state.pending_root = new_root;
            state.recovery_ready_at = now.saturating_add(RECOVERY_DELAY_SECONDS);
        }
        Action::CancelRecovery => {
            if !state.clear_pending() {
                return Err(VaultError::NoPendingRecovery.into());
            }
        }
    }
    if signed.relay_fee > 0 {
        move_lamports(vault, relayer, signed.relay_fee, floor)?;
    }
    // State is written before any cross-program call: the leaf is spent whatever the callee does.
    state.pack(&mut vault.try_borrow_mut_data()?)?;
    // A consumed signature buffer is closed and its rent returned to the relayer.
    if proof == Proof::Buffer {
        close(buffer, relayer)?;
    }
    if let Action::TransferToken { amount, decimals, .. } = action {
        let (token_program, source, mint, destination) = (&accounts[3], &accounts[4], &accounts[5], &accounts[6]);
        transfer_checked(token_program, source, mint, destination, vault, &state, amount, decimals)?;
    }
    Ok(())
}

/// SPL Token TransferChecked out of a token account the vault owns, signed with the vault's seeds.
#[allow(clippy::too_many_arguments)]
fn transfer_checked<'a>(
    token_program: &AccountInfo<'a>,
    source: &AccountInfo<'a>,
    mint: &AccountInfo<'a>,
    destination: &AccountInfo<'a>,
    vault: &AccountInfo<'a>,
    state: &VaultState,
    amount: u64,
    decimals: u8,
) -> ProgramResult {
    let mut data = [0u8; 10];
    data[0] = 12; // TransferChecked
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    data[9] = decimals;
    let ix = Instruction {
        program_id: *token_program.key,
        accounts: vec![
            AccountMeta::new(*source.key, false),
            AccountMeta::new_readonly(*mint.key, false),
            AccountMeta::new(*destination.key, false),
            AccountMeta::new_readonly(*vault.key, true),
        ],
        data: data.to_vec(),
    };
    invoke_signed(
        &ix,
        &[source.clone(), mint.clone(), destination.clone(), vault.clone(), token_program.clone()],
        &[&[VAULT_SEED, &state.vault_id, &[state.bump]]],
    )
}

/// Write a chunk of a signature and path into the relayer's buffer for this vault, creating it (the relayer pays
/// rent) on first use. Chunks of up to about 900 bytes fit a classic 1,232-byte transaction.
fn stage_sig(program_id: &Pubkey, accounts: &[AccountInfo], offset: u16, bytes: &[u8]) -> ProgramResult {
    let it = &mut accounts.iter();
    let buffer = next_account_info(it)?;
    let relayer = next_account_info(it)?;
    let vault = next_account_info(it)?;
    let system = next_account_info(it)?;
    if !relayer.is_signer || !relayer.is_writable {
        return Err(ProgramError::MissingRequiredSignature);
    }
    load_vault(program_id, vault)?;
    let start = offset as usize;
    if start + bytes.len() > PROOF_BYTES {
        return Err(VaultError::BufferOverflow.into());
    }
    if buffer.owner != program_id {
        let (pda, bump) =
            Pubkey::find_program_address(&[BUFFER_SEED, vault.key.as_ref(), relayer.key.as_ref()], program_id);
        if pda != *buffer.key {
            return Err(VaultError::InvalidBuffer.into());
        }
        if *system.key != system_program::ID {
            return Err(ProgramError::IncorrectProgramId);
        }
        create_pda(
            program_id,
            relayer,
            buffer,
            system,
            BUFFER_SIZE,
            &[BUFFER_SEED, vault.key.as_ref(), relayer.key.as_ref(), &[bump]],
        )?;
        let mut d = buffer.try_borrow_mut_data()?;
        d[..8].copy_from_slice(&BUFFER_DISCRIMINATOR);
        d[8] = bump;
    } else {
        check_buffer(program_id, buffer, vault, relayer)?;
    }
    buffer.try_borrow_mut_data()?[BUFFER_HEADER + start..BUFFER_HEADER + start + bytes.len()].copy_from_slice(bytes);
    Ok(())
}

/// Return the rent of an abandoned buffer to its relayer.
fn close_buffer(program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let it = &mut accounts.iter();
    let buffer = next_account_info(it)?;
    let relayer = next_account_info(it)?;
    let vault = next_account_info(it)?;
    if !relayer.is_signer || !relayer.is_writable {
        return Err(ProgramError::MissingRequiredSignature);
    }
    check_buffer(program_id, buffer, vault, relayer)?;
    close(buffer, relayer)
}

/// The buffer must be this program's signature buffer at PDA ["sig", vault, relayer].
fn check_buffer(
    program_id: &Pubkey,
    buffer: &AccountInfo,
    vault: &AccountInfo,
    relayer: &AccountInfo,
) -> ProgramResult {
    if buffer.owner != program_id || buffer.data_len() != BUFFER_SIZE {
        return Err(VaultError::InvalidBuffer.into());
    }
    let d = buffer.try_borrow_data()?;
    if d[..8] != BUFFER_DISCRIMINATOR {
        return Err(VaultError::InvalidBuffer.into());
    }
    let pda =
        Pubkey::create_program_address(&[BUFFER_SEED, vault.key.as_ref(), relayer.key.as_ref(), &[d[8]]], program_id)
            .map_err(|_| VaultError::InvalidBuffer)?;
    if pda != *buffer.key {
        return Err(VaultError::InvalidBuffer.into());
    }
    Ok(())
}

/// Close a program-owned account: all its lamports to `to`, no data, back to the system program.
fn close(account: &AccountInfo, to: &AccountInfo) -> ProgramResult {
    let l = account.lamports();
    **account.try_borrow_mut_lamports()? = 0;
    let to_have = to.lamports();
    **to.try_borrow_mut_lamports()? = to_have.checked_add(l).ok_or(ProgramError::ArithmeticOverflow)?;
    account.resize(0)?;
    account.assign(&system_program::ID);
    Ok(())
}

/// The vault account, checked: owned by this program, a vault, at its own PDA.
fn load_vault(program_id: &Pubkey, vault: &AccountInfo) -> Result<VaultState, ProgramError> {
    if vault.owner != program_id {
        return Err(VaultError::InvalidVault.into());
    }
    let state = VaultState::unpack(&vault.try_borrow_data()?).map_err(|_| VaultError::InvalidVault)?;
    let pda = Pubkey::create_program_address(&[VAULT_SEED, &state.vault_id, &[state.bump]], program_id)
        .map_err(|_| VaultError::InvalidVault)?;
    if pda != *vault.key {
        return Err(VaultError::InvalidVault.into());
    }
    Ok(state)
}

/// Move lamports out of the vault, never below its rent-exempt floor.
fn move_lamports(vault: &AccountInfo, to: &AccountInfo, amount: u64, floor: u64) -> ProgramResult {
    let have = vault.lamports();
    if have.checked_sub(amount).is_none_or(|left| left < floor) {
        return Err(VaultError::InsufficientFunds.into());
    }
    **vault.try_borrow_mut_lamports()? = have - amount;
    let to_have = to.lamports();
    **to.try_borrow_mut_lamports()? = to_have.checked_add(amount).ok_or(ProgramError::ArithmeticOverflow)?;
    Ok(())
}
