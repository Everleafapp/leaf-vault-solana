import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey } from "@solana/web3.js";
import { bufferAddress, vaultAddress, vaultId } from "../src/pda.js";
import { concat, keccak256, utf8 } from "../src/bytes.js";

const PROGRAM = new PublicKey("11111111111111111111111111111112");

test("vault id is keccak256 of the label, cluster, first root and public seed", () => {
  const c = new Uint8Array(32).fill(1);
  const r = new Uint8Array(32).fill(2);
  const s = new Uint8Array(32).fill(3);
  assert.deepEqual(vaultId(c, r, s), keccak256(concat(utf8("everleaf/leaf-vault-solana/v1/vault"), c, r, s)));
  assert.notDeepEqual(vaultId(c, r, s), vaultId(c, s, r));
  assert.throws(() => vaultId(c.subarray(1), r, s), /32 bytes/);
});

test("vault and buffer addresses are off-curve PDAs and differ per input", () => {
  const c = new Uint8Array(32).fill(1);
  const [v1] = vaultAddress(PROGRAM, c, new Uint8Array(32).fill(2), new Uint8Array(32).fill(3));
  const [v2] = vaultAddress(PROGRAM, c, new Uint8Array(32).fill(4), new Uint8Array(32).fill(3));
  assert.ok(!PublicKey.isOnCurve(v1.toBytes()));
  assert.notEqual(v1.toBase58(), v2.toBase58());
  const relayer = new PublicKey(new Uint8Array(32).fill(9));
  const [b1] = bufferAddress(PROGRAM, v1, relayer);
  const [b2] = bufferAddress(PROGRAM, v2, relayer);
  assert.notEqual(b1.toBase58(), b2.toBase58());
});
