/**
 * Key separation. A WOTS+ leaf may sign once, ever, so one secret must never back two vaults: the same leaf signed
 * for each would leak enough to forge. The client therefore never gives the Quantum Kit a master secret directly but
 * a seed derived for this program on this cluster:
 *
 *   solana_seed = keccak256(master || "everleaf/leaf-vault-solana/v1/seed" || cluster || program_id)
 *
 * A master secret (for example a 24-word phrase's entropy) used for an EVM vault and a Solana vault, or for devnet and
 * mainnet, therefore yields unrelated trees.
 */
import { PublicKey } from "@solana/web3.js";
import { check32, fromBase58, keccak256, utf8 } from "./bytes.js";
import { SEED_LABEL } from "./constants.js";

export function solanaSeed(master: Uint8Array, cluster: Uint8Array, programId: PublicKey): Uint8Array {
  return keccak256(check32("master", master), utf8(SEED_LABEL), check32("cluster", cluster), programId.toBytes());
}

/** A cluster tag from a genesis hash (base58), as returned by getGenesisHash(). */
export function clusterTag(genesisHash: string): Uint8Array {
  return check32("genesis hash", fromBase58(genesisHash));
}
