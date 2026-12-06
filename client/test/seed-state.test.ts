import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey } from "@solana/web3.js";
import { clusterTag, solanaSeed } from "../src/seed.js";
import { decodeVault } from "../src/state.js";
import { GENESIS } from "../src/constants.js";
import { toHex } from "../src/bytes.js";

test("seeds differ per cluster and per program, and never equal the master", () => {
  const master = new Uint8Array(32).fill(5);
  const p1 = new PublicKey(new Uint8Array(32).fill(1));
  const p2 = new PublicKey(new Uint8Array(32).fill(2));
  const dev = clusterTag(GENESIS.devnet);
  const main = clusterTag(GENESIS.mainnet);
  const seeds = [solanaSeed(master, dev, p1), solanaSeed(master, main, p1), solanaSeed(master, dev, p2), master].map(toHex);
  assert.equal(new Set(seeds).size, 4);
  assert.throws(() => clusterTag("abc"));
});

test("decodes the program's vault layout", () => {
  const d = new Uint8Array(240);
  d.set(Buffer.from("LEAFVLT1"), 0);
  d[8] = 1;
  d[9] = 254;
  d.fill(4, 112, 144);
  const v = new DataView(d.buffer);
  v.setBigInt64(208, -7n, true);
  v.setUint32(216, 8, true);
  v.setUint32(220, 9, true);
  v.setUint32(224, 4090, true);
  v.setUint32(228, 11, true);
  v.setUint32(232, 12, true);
  const s = decodeVault(d);
  assert.equal(s.bump, 254);
  assert.deepEqual(s.root, new Uint8Array(32).fill(4));
  assert.deepEqual([s.recoveryReadyAt, s.epoch, s.nextLeaf, s.nextReserved, s.guardianEpoch, s.nextGuardianLeaf], [-7n, 8, 9, 4090, 11, 12]);
  d[0] = 0;
  assert.throws(() => decodeVault(d), /not a Leaf Vault/);
  assert.throws(() => decodeVault(d.subarray(1)), /240 bytes/);
});
