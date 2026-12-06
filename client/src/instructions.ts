/**
 * Instruction builders (programs/leaf-vault/src/instruction.rs). Signed actions put the vault, the relayer (fee payer
 * and signer), and the relayer's buffer (staged mode) or the program id (inline mode) first, then the action's own
 * accounts.
 */
import { PublicKey, SystemProgram, TransactionInstruction, type AccountMeta } from "@solana/web3.js";
import { check32, concat, i64le, u16le, u32le, u64le, u8 } from "./bytes.js";
import { IX, MODE_BUFFER, MODE_INLINE, PROOF_BYTES, STAGE_CHUNK } from "./constants.js";
import type { Action, Signed } from "./digest.js";
import { bufferAddress } from "./pda.js";

export function createIx(
  programId: PublicKey,
  vault: PublicKey,
  payer: PublicKey,
  cluster: Uint8Array,
  firstRoot: Uint8Array,
  pubSeed: Uint8Array,
): TransactionInstruction {
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: vault, isSigner: false, isWritable: true },
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.from(concat(u8(IX.create), check32("cluster", cluster), check32("firstRoot", firstRoot), check32("pubSeed", pubSeed))),
  });
}

/** The non-account arguments of an action, after the proof. */
function args(a: Action): Uint8Array {
  switch (a.type) {
    case "withdrawSol":
      return u64le(a.lamports);
    case "transferToken":
      return concat(u64le(a.amount), u8(a.decimals));
    case "regrow":
    case "proposeRecovery":
      return check32("newRoot", a.newRoot);
    case "setGuardian":
      return check32("guardianRoot", a.guardianRoot);
    case "cancelRecovery":
      return new Uint8Array(0);
  }
}

/** The accounts an action needs after vault, relayer and buffer slot. `source` is the vault's token account. */
function actionAccounts(a: Action, source?: PublicKey): AccountMeta[] {
  switch (a.type) {
    case "withdrawSol":
      return [{ pubkey: a.recipient, isSigner: false, isWritable: true }];
    case "transferToken":
      if (!source) throw new Error("transferToken needs the vault's source token account");
      return [
        { pubkey: a.tokenProgram, isSigner: false, isWritable: false },
        { pubkey: source, isSigner: false, isWritable: true },
        { pubkey: a.mint, isSigner: false, isWritable: false },
        { pubkey: a.destination, isSigner: false, isWritable: true },
      ];
    default:
      return [];
  }
}

export interface SignedIxParams {
  programId: PublicKey;
  vault: PublicKey;
  relayer: PublicKey;
  signed: Signed;
  action: Action;
  /** Signature followed by authentication path (2,528 bytes) for inline mode; omit to read the relayer's buffer. */
  proof?: Uint8Array;
  /** TransferToken only: the vault-owned token account to move tokens out of. */
  source?: PublicKey;
}

export function signedIx(p: SignedIxParams): TransactionInstruction {
  const tag = IX[p.action.type];
  let proofPart: Uint8Array;
  let slot: PublicKey;
  if (p.proof) {
    if (p.proof.length !== PROOF_BYTES) throw new Error(`a proof is ${PROOF_BYTES} bytes`);
    proofPart = concat(u8(MODE_INLINE), p.proof);
    slot = p.programId;
  } else {
    proofPart = u8(MODE_BUFFER);
    slot = bufferAddress(p.programId, p.vault, p.relayer)[0];
  }
  const data = concat(u8(tag), u32le(p.signed.leaf), i64le(p.signed.expiresAt), u64le(p.signed.relayFee), proofPart, args(p.action));
  return new TransactionInstruction({
    programId: p.programId,
    keys: [
      { pubkey: p.vault, isSigner: false, isWritable: true },
      { pubkey: p.relayer, isSigner: true, isWritable: true },
      { pubkey: slot, isSigner: false, isWritable: !p.proof },
      ...actionAccounts(p.action, p.source),
    ],
    data: Buffer.from(data),
  });
}

export function executeRecoveryIx(programId: PublicKey, vault: PublicKey): TransactionInstruction {
  return new TransactionInstruction({
    programId,
    keys: [{ pubkey: vault, isSigner: false, isWritable: true }],
    data: Buffer.from([IX.executeRecovery]),
  });
}

/** StageSig instructions that upload `proof` into the relayer's buffer, one per classic-size transaction. */
export function stageIxs(programId: PublicKey, vault: PublicKey, relayer: PublicKey, proof: Uint8Array, chunk = STAGE_CHUNK): TransactionInstruction[] {
  if (proof.length !== PROOF_BYTES) throw new Error(`a proof is ${PROOF_BYTES} bytes`);
  const [buffer] = bufferAddress(programId, vault, relayer);
  const out: TransactionInstruction[] = [];
  for (let o = 0; o < proof.length; o += chunk) {
    out.push(
      new TransactionInstruction({
        programId,
        keys: [
          { pubkey: buffer, isSigner: false, isWritable: true },
          { pubkey: relayer, isSigner: true, isWritable: true },
          { pubkey: vault, isSigner: false, isWritable: false },
          { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        ],
        data: Buffer.from(concat(u8(IX.stageSig), u16le(o), proof.subarray(o, o + chunk))),
      }),
    );
  }
  return out;
}

export function closeBufferIx(programId: PublicKey, vault: PublicKey, relayer: PublicKey): TransactionInstruction {
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: bufferAddress(programId, vault, relayer)[0], isSigner: false, isWritable: true },
      { pubkey: relayer, isSigner: true, isWritable: true },
      { pubkey: vault, isSigner: false, isWritable: false },
    ],
    data: Buffer.from([IX.closeBuffer]),
  });
}
