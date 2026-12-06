import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey } from "@solana/web3.js";
import { levelsFromLeaves, rootFromPath, leafFromSignature, wotsLeaf, rootOf } from "@everleaf/quantum-kit/wots";
import { MemoryLedger } from "@everleaf/quantum-kit/vault";
import { VaultKeys, signAction } from "../src/signer.js";
import { digest, type Action } from "../src/digest.js";
import { SIG_BYTES } from "../src/constants.js";

const pk = (b: number) => new PublicKey(new Uint8Array(32).fill(b));
const seed = new Uint8Array(32).fill(0x42);
const cluster = new Uint8Array(32).fill(0xc1);

/** A tree whose leaves 0..3 and 4080 are real and the rest filler: enough to check proofs without a full build. */
function partialTree(keys: VaultKeys, kind: number, epoch: number) {
  const ctx = { pubSeed: keys.pubSeed, kind, epoch };
  const leaves = Array.from({ length: 4096 }, (_, i) => (i < 4 || i === 4080 ? wotsLeaf(seed, ctx, i) : new Uint8Array(32).fill(i & 0xff)));
  const levels = levelsFromLeaves(leaves, ctx);
  keys.setTree(kind, epoch, levels);
  return { ctx, root: rootOf(levels) };
}

test("signAction claims the leaf and produces a proof the scheme accepts", async () => {
  const keys = new VaultKeys(seed);
  const { ctx, root } = partialTree(keys, 0, 0);
  const ledger = new MemoryLedger();
  const action: Action = { type: "withdrawSol", recipient: pk(9), lamports: 1n };
  const signed = { leaf: 2, expiresAt: 2_000_000_000n, relayFee: 0n };
  const base = { keys, ledger, cluster, programId: pk(1), vault: pk(2), epoch: 0, signed, action };
  const out = await signAction(base);
  assert.deepEqual(out.digest, digest({ cluster, programId: pk(1), vault: pk(2), epoch: 0 }, signed, action));
  const leaf = leafFromSignature(out.proof.subarray(0, SIG_BYTES), out.digest, ctx, 2);
  const path = Array.from({ length: 12 }, (_, h) => out.proof.subarray(SIG_BYTES + 32 * h, SIG_BYTES + 32 * h + 32));
  assert.deepEqual(rootFromPath(leaf, 2, path, ctx), root);
  // The same leaf again is refused by the ledger, before any signature exists.
  await assert.rejects(signAction(base), /already used/);
});

test("reserved leaves sign only management actions; guardian needs its seed", async () => {
  const keys = new VaultKeys(seed);
  partialTree(keys, 0, 0);
  const ledger = new MemoryLedger();
  const common = { keys, ledger, cluster, programId: pk(1), vault: pk(2), epoch: 0 };
  await assert.rejects(
    signAction({ ...common, signed: { leaf: 4080, expiresAt: 1n, relayFee: 0n }, action: { type: "withdrawSol", recipient: pk(9), lamports: 1n } }),
    /reserved/,
  );
  await signAction({ ...common, signed: { leaf: 4080, expiresAt: 1n, relayFee: 0n }, action: { type: "cancelRecovery" } });
  await assert.rejects(
    signAction({ ...common, epoch: 1, signed: { leaf: 0, expiresAt: 1n, relayFee: 0n }, action: { type: "proposeRecovery", newRoot: new Uint8Array(32).fill(1) } }),
    /no guardian seed/,
  );
});
