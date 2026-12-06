/**
 * Constants shared with the program (programs/leaf-vault/src). Changing any of them breaks compatibility.
 */
import { PublicKey } from "@solana/web3.js";

export const DOMAIN_LABEL = "everleaf/leaf-vault-solana/v1";
export const VAULT_ID_LABEL = "everleaf/leaf-vault-solana/v1/vault";
export const SEED_LABEL = "everleaf/leaf-vault-solana/v1/seed";

export const VAULT_SEED = "vault";
export const BUFFER_SEED = "sig";

export const VAULT_SIZE = 240;
export const BUFFER_HEADER = 16;
export const SIG_BYTES = 2144;
export const PATH_BYTES = 384;
export const PROOF_BYTES = SIG_BYTES + PATH_BYTES;
export const BUFFER_SIZE = BUFFER_HEADER + PROOF_BYTES;

/** Instruction numbers (byte 0 of instruction data). */
export const IX = {
  create: 0,
  withdrawSol: 1,
  transferToken: 2,
  regrow: 3,
  setGuardian: 4,
  cancelRecovery: 5,
  proposeRecovery: 6,
  executeRecovery: 7,
  stageSig: 8,
  closeBuffer: 9,
} as const;

export const MODE_INLINE = 0;
export const MODE_BUFFER = 1;

export const KIND_MAIN = 0;
export const KIND_GUARDIAN = 1;
export const RESERVED_START = 4080;
export const RECOVERY_DELAY_SECONDS = 7 * 24 * 60 * 60;

/** Chunk size for StageSig: one chunk per classic 1,232-byte transaction. */
export const STAGE_CHUNK = 900;
/** Compute units a signed action requests (worst case measured at about 167,000). */
export const COMPUTE_UNITS = 250_000;

export const TOKEN_PROGRAM_ID = new PublicKey("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
export const TOKEN_2022_PROGRAM_ID = new PublicKey("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");

/** Genesis hashes, used as the vault's declared cluster tag. */
export const GENESIS = {
  devnet: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
  testnet: "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY",
  mainnet: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
} as const;

/** Error codes of the program (ProgramError::Custom). */
export const ERRORS = [
  "InvalidVault",
  "AlreadyInitialized",
  "ZeroRoot",
  "Expired",
  "LeafOutOfRange",
  "LeafUsed",
  "BadSignature",
  "ReservedLeafAction",
  "NoGuardian",
  "NoPendingRecovery",
  "RecoveryNotReady",
  "InsufficientFunds",
  "InvalidTokenProgram",
  "InvalidBuffer",
  "BufferOverflow",
  "InvalidRecipient",
] as const;
