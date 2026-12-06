/**
 * What a one-time key signs (programs/leaf-vault/src/digest.rs):
 *
 *   keccak256(DOMAIN || action u8 || cluster || program_id || vault || kind u8 || epoch u32 || leaf u32
 *             || expires_at i64 || relay_fee u64 || payload)                         integers little-endian
 */
import { PublicKey } from "@solana/web3.js";
import { check32, concat, i64le, keccak256, u32le, u64le, u8, utf8 } from "./bytes.js";
import { DOMAIN_LABEL, KIND_GUARDIAN, KIND_MAIN } from "./constants.js";

export const DOMAIN = keccak256(utf8(DOMAIN_LABEL));

export type Action =
  | { type: "withdrawSol"; recipient: PublicKey; lamports: bigint }
  | { type: "transferToken"; tokenProgram: PublicKey; mint: PublicKey; destination: PublicKey; amount: bigint; decimals: number }
  | { type: "regrow"; newRoot: Uint8Array }
  | { type: "setGuardian"; guardianRoot: Uint8Array }
  | { type: "cancelRecovery" }
  | { type: "proposeRecovery"; newRoot: Uint8Array };

/** The fields every signed instruction carries besides the action. */
export interface Signed {
  leaf: number;
  /** Unix seconds; the action fails after it. */
  expiresAt: bigint;
  /** Lamports the vault pays the relayer that submits it. */
  relayFee: bigint;
}

export const ACTION_TAG: Record<Action["type"], number> = {
  withdrawSol: 1,
  transferToken: 2,
  regrow: 3,
  setGuardian: 4,
  cancelRecovery: 5,
  proposeRecovery: 6,
};

/** The guardian tree signs ProposeRecovery; the main tree signs everything else. */
export function treeKind(a: Action): number {
  return a.type === "proposeRecovery" ? KIND_GUARDIAN : KIND_MAIN;
}

/** Only these may be signed by a reserved main leaf (4080..4095). */
export function isManagement(a: Action): boolean {
  return a.type === "regrow" || a.type === "setGuardian" || a.type === "cancelRecovery";
}

export function payload(a: Action): Uint8Array {
  switch (a.type) {
    case "withdrawSol":
      return concat(a.recipient.toBytes(), u64le(a.lamports));
    case "transferToken":
      return concat(a.tokenProgram.toBytes(), a.mint.toBytes(), a.destination.toBytes(), u64le(a.amount), u8(a.decimals));
    case "regrow":
    case "proposeRecovery":
      return check32("newRoot", a.newRoot);
    case "setGuardian":
      return check32("guardianRoot", a.guardianRoot);
    case "cancelRecovery":
      return new Uint8Array(0);
  }
}

export interface DigestContext {
  cluster: Uint8Array;
  programId: PublicKey;
  vault: PublicKey;
  /** The main epoch, or the guardian epoch for proposeRecovery. */
  epoch: number;
}

export function preimage(ctx: DigestContext, signed: Signed, action: Action): Uint8Array {
  return concat(
    DOMAIN,
    u8(ACTION_TAG[action.type]),
    check32("cluster", ctx.cluster),
    ctx.programId.toBytes(),
    ctx.vault.toBytes(),
    u8(treeKind(action)),
    u32le(ctx.epoch),
    u32le(signed.leaf),
    i64le(signed.expiresAt),
    u64le(signed.relayFee),
    payload(action),
  );
}

export function digest(ctx: DigestContext, signed: Signed, action: Action): Uint8Array {
  return keccak256(preimage(ctx, signed, action));
}
