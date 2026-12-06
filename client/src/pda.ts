/**
 * Addresses: the vault PDA ["vault", vault_id] and the relayer's signature buffer ["sig", vault, relayer].
 *
 *   vault_id = keccak256("everleaf/leaf-vault-solana/v1/vault" || cluster || first_root || pub_seed)
 */
import { PublicKey } from "@solana/web3.js";
import { check32, keccak256, utf8 } from "./bytes.js";
import { BUFFER_SEED, VAULT_ID_LABEL, VAULT_SEED } from "./constants.js";

export function vaultId(cluster: Uint8Array, firstRoot: Uint8Array, pubSeed: Uint8Array): Uint8Array {
  return keccak256(utf8(VAULT_ID_LABEL), check32("cluster", cluster), check32("firstRoot", firstRoot), check32("pubSeed", pubSeed));
}

export function vaultAddress(
  programId: PublicKey,
  cluster: Uint8Array,
  firstRoot: Uint8Array,
  pubSeed: Uint8Array,
): [PublicKey, number] {
  return PublicKey.findProgramAddressSync([utf8(VAULT_SEED), vaultId(cluster, firstRoot, pubSeed)], programId);
}

export function bufferAddress(programId: PublicKey, vault: PublicKey, relayer: PublicKey): [PublicKey, number] {
  return PublicKey.findProgramAddressSync([utf8(BUFFER_SEED), vault.toBytes(), relayer.toBytes()], programId);
}
