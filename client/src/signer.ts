/**
 * Signing with the Everleaf Quantum Kit. The kit's `wots` module produces exactly the signatures the program checks;
 * this file adds the Solana digest, the leaf rules and the ledger.
 *
 * ONE USE PER LEAF. signAction() records the leaf in the ledger before a signature exists, and refuses a leaf the
 * ledger already holds. Use a durable ledger (FileLedger or your own) for real vaults.
 */
import { PublicKey } from "@solana/web3.js";
import { authPath, buildTree, pubSeedOf, rootOf, wotsSign, type TreeLevels } from "@everleaf/quantum-kit/wots";
import { treeId, type LeafLedger } from "@everleaf/quantum-kit/vault";
import { check32, concat } from "./bytes.js";
import { KIND_GUARDIAN, KIND_MAIN, PROOF_BYTES, RESERVED_START } from "./constants.js";
import { digest, isManagement, treeKind, type Action, type Signed } from "./digest.js";

/**
 * The secrets of one vault: the main seed (already separated per cluster and program, see seed.ts) and an optional
 * guardian seed. Every tree hashes under the main seed's public seed, the guardian tree included.
 */
export class VaultKeys {
  readonly pubSeed: Uint8Array;
  private trees = new Map<string, TreeLevels>();

  constructor(
    private readonly seed: Uint8Array,
    private readonly guardianSeed?: Uint8Array,
  ) {
    check32("seed", seed);
    if (guardianSeed) check32("guardian seed", guardianSeed);
    this.pubSeed = pubSeedOf(seed);
  }

  private seedFor(kind: number): Uint8Array {
    if (kind === KIND_MAIN) return this.seed;
    if (!this.guardianSeed) throw new Error("no guardian seed");
    return this.guardianSeed;
  }

  /** Use an already built tree (for example one loaded from a cache). */
  setTree(kind: number, epoch: number, levels: TreeLevels): void {
    this.trees.set(`${kind}/${epoch}`, levels);
  }

  /** The tree of (kind, epoch), built on first use: about 4.1 million keccak calls, tens of seconds. */
  tree(kind: number, epoch: number, onProgress?: (done: number) => void): TreeLevels {
    const k = `${kind}/${epoch}`;
    let t = this.trees.get(k);
    if (!t) {
      t = buildTree(this.seedFor(kind), { pubSeed: this.pubSeed, kind, epoch }, onProgress);
      this.trees.set(k, t);
    }
    return t;
  }

  root(kind: number, epoch: number): Uint8Array {
    return rootOf(this.tree(kind, epoch));
  }

  /** Signature and authentication path for `digest`, without any ledger. Prefer signAction. */
  prove(kind: number, epoch: number, leaf: number, d: Uint8Array): Uint8Array {
    const sig = wotsSign(this.seedFor(kind), { pubSeed: this.pubSeed, kind, epoch }, leaf, d);
    const proof = concat(...sig, ...authPath(this.tree(kind, epoch), leaf));
    if (proof.length !== PROOF_BYTES) throw new Error("bad proof length");
    return proof;
  }
}

export interface SignActionParams {
  keys: VaultKeys;
  ledger: LeafLedger;
  cluster: Uint8Array;
  programId: PublicKey;
  vault: PublicKey;
  /** The vault's current main epoch, or its guardian epoch for proposeRecovery (read them with decodeVault). */
  epoch: number;
  signed: Signed;
  action: Action;
}

export interface SignedAction {
  digest: Uint8Array;
  proof: Uint8Array;
}

/** Claim the leaf in the ledger, then sign the action's digest. */
export async function signAction(p: SignActionParams): Promise<SignedAction> {
  const kind = treeKind(p.action);
  const leaf = p.signed.leaf;
  if (!Number.isInteger(leaf) || leaf < 0 || leaf >= 4096) throw new Error("leaf out of range");
  if (kind === KIND_MAIN && leaf >= RESERVED_START && !isManagement(p.action)) {
    throw new Error("reserved leaves (4080..4095) sign only regrow, setGuardian and cancelRecovery");
  }
  if (kind === KIND_GUARDIAN && p.epoch === 0) throw new Error("guardian trees start at guardian epoch 1");
  const d = digest({ cluster: p.cluster, programId: p.programId, vault: p.vault, epoch: p.epoch }, p.signed, p.action);
  p.keys.tree(kind, p.epoch); // build before claiming, so a slow build cannot strand a claimed leaf
  await p.ledger.claim(treeId(p.keys.pubSeed, kind, p.epoch), leaf);
  return { digest: d, proof: p.keys.prove(kind, p.epoch, leaf, d) };
}
