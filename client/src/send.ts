/**
 * Submitting signed actions. Anyone may submit: the relayer pays the transaction fees and receives the signed relay
 * fee from the vault. Two modes:
 *
 *   inline  one ~2,800-byte v1 transaction (SIMD-0385); needs a cluster with v1 and the 4,096-byte size (SIMD-0296)
 *   staged  three StageSig transactions (classic size) and the action reading the relayer's buffer
 *   auto    inline, falling back to staged if the cluster refuses the large transaction
 */
import {
  ComputeBudgetProgram,
  Connection,
  Keypair,
  PublicKey,
  Transaction,
  sendAndConfirmTransaction,
  type TransactionInstruction,
} from "@solana/web3.js";
import { COMPUTE_UNITS } from "./constants.js";
import type { Action, Signed } from "./digest.js";
import { signedIx, stageIxs } from "./instructions.js";
import { signedWireV1, type V1Config } from "./wire.js";

export type SubmitMode = "inline" | "staged" | "auto";

export interface SubmitParams {
  connection: Connection;
  relayer: Keypair;
  programId: PublicKey;
  vault: PublicKey;
  signed: Signed;
  action: Action;
  proof: Uint8Array;
  /** TransferToken only: the vault's source token account. */
  source?: PublicKey;
  mode?: SubmitMode;
}

export interface SubmitResult {
  mode: "inline" | "staged";
  signatures: string[];
}

const budget = () => ComputeBudgetProgram.setComputeUnitLimit({ units: COMPUTE_UNITS });

/**
 * The v1 budget for an inline action: compute units as the staged path asks for, and a loaded-accounts limit (v1
 * reads an unset limit as 0) large enough for the vault, its program and a token program.
 */
export const INLINE_V1_CONFIG: V1Config = { computeUnitLimit: COMPUTE_UNITS, loadedAccountsDataSizeLimit: 4 * 1024 * 1024 };

/** Send a v1 transaction of any size up to 4,096 bytes and wait for confirmation. */
export async function sendLarge(connection: Connection, ixs: TransactionInstruction[], payer: Keypair, config: V1Config = INLINE_V1_CONFIG): Promise<string> {
  const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash("confirmed");
  const wire = signedWireV1(ixs, payer, blockhash, config);
  const sig = await connection.sendRawTransaction(wire, { preflightCommitment: "confirmed" });
  const res = await connection.confirmTransaction({ signature: sig, blockhash, lastValidBlockHeight }, "confirmed");
  if (res.value.err) throw new Error(`transaction ${sig} failed: ${JSON.stringify(res.value.err)}`);
  return sig;
}

async function sendSmall(connection: Connection, ixs: TransactionInstruction[], payer: Keypair): Promise<string> {
  return sendAndConfirmTransaction(connection, new Transaction().add(...ixs), [payer], { commitment: "confirmed" });
}

export async function submitAction(p: SubmitParams): Promise<SubmitResult> {
  const mode = p.mode ?? "auto";
  const base = { programId: p.programId, vault: p.vault, relayer: p.relayer.publicKey, signed: p.signed, action: p.action, source: p.source };
  if (mode !== "staged") {
    try {
      const sig = await sendLarge(p.connection, [signedIx({ ...base, proof: p.proof })], p.relayer);
      return { mode: "inline", signatures: [sig] };
    } catch (e) {
      // Only a refused large or v1 transaction falls back; a failed program check is a real error.
      const msg = String((e as Error).message ?? e);
      if (mode === "inline" || !/too large|exceeds|packet|size|base64 encoded|version|deserializ|sanitiz|invalid transaction/i.test(msg)) throw e;
    }
  }
  const signatures: string[] = [];
  for (const ix of stageIxs(p.programId, p.vault, p.relayer.publicKey, p.proof)) {
    signatures.push(await sendSmall(p.connection, [ix], p.relayer));
  }
  signatures.push(await sendSmall(p.connection, [budget(), signedIx(base)], p.relayer));
  return { mode: "staged", signatures };
}
