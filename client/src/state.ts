/** Decode a vault account (programs/leaf-vault/src/state.rs, 240 bytes, little-endian). */
import { VAULT_SIZE } from "./constants.js";

export interface VaultState {
  bump: number;
  vaultId: Uint8Array;
  cluster: Uint8Array;
  pubSeed: Uint8Array;
  root: Uint8Array;
  guardianRoot: Uint8Array;
  pendingRoot: Uint8Array;
  recoveryReadyAt: bigint;
  epoch: number;
  nextLeaf: number;
  nextReserved: number;
  guardianEpoch: number;
  nextGuardianLeaf: number;
}

const DISCRIMINATOR = "LEAFVLT1";

export function decodeVault(data: Uint8Array): VaultState {
  if (data.length !== VAULT_SIZE) throw new Error(`a vault account is ${VAULT_SIZE} bytes`);
  if (Buffer.from(data.subarray(0, 8)).toString("latin1") !== DISCRIMINATOR || data[8] !== 1) throw new Error("not a Leaf Vault account");
  const v = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const b32 = (o: number) => data.slice(o, o + 32);
  return {
    bump: data[9],
    vaultId: b32(16),
    cluster: b32(48),
    pubSeed: b32(80),
    root: b32(112),
    guardianRoot: b32(144),
    pendingRoot: b32(176),
    recoveryReadyAt: v.getBigInt64(208, true),
    epoch: v.getUint32(216, true),
    nextLeaf: v.getUint32(220, true),
    nextReserved: v.getUint32(224, true),
    guardianEpoch: v.getUint32(228, true),
    nextGuardianLeaf: v.getUint32(232, true),
  };
}
