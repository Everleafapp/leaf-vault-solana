import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey } from "@solana/web3.js";
import { DOMAIN, digest, isManagement, preimage, treeKind, type Action } from "../src/digest.js";
import { keccak256, toHex } from "../src/bytes.js";

const pk = (b: number) => new PublicKey(new Uint8Array(32).fill(b));
const ctx = { cluster: new Uint8Array(32).fill(0xc1), programId: pk(0xd2), vault: pk(0xe3), epoch: 3 };
const signed = { leaf: 7, expiresAt: 1_900_000_000n, relayFee: 5_000n };

test("domain tag matches the program's constant", () => {
  assert.equal(toHex(DOMAIN), "1ebd901a22584e5107f13ab349deece37fed37d8290b004ff7d6ebb2c970b286");
});

test("preimage layout matches digest.rs", () => {
  const a: Action = { type: "withdrawSol", recipient: pk(0xaa), lamports: 0x0102n };
  const p = preimage(ctx, signed, a);
  assert.equal(p.length, 32 + 1 + 96 + 1 + 4 + 4 + 8 + 8 + 40);
  assert.equal(p[32], 1);
  assert.equal(p[129], 0);
  assert.deepEqual(Array.from(p.subarray(130, 134)), [3, 0, 0, 0]);
  assert.deepEqual(Array.from(p.subarray(134, 138)), [7, 0, 0, 0]);
  assert.deepEqual(Array.from(p.subarray(186, 188)), [2, 1]);
  assert.deepEqual(digest(ctx, signed, a), keccak256(p));
});

test("tree kinds and management actions", () => {
  const root = new Uint8Array(32);
  assert.equal(treeKind({ type: "proposeRecovery", newRoot: root }), 1);
  assert.equal(treeKind({ type: "regrow", newRoot: root }), 0);
  assert.ok(isManagement({ type: "cancelRecovery" }));
  assert.ok(!isManagement({ type: "withdrawSol", recipient: pk(1), lamports: 1n }));
});

test("every action has its own tag", () => {
  const root = new Uint8Array(32).fill(8);
  const all: Action[] = [
    { type: "withdrawSol", recipient: pk(1), lamports: 2n },
    { type: "transferToken", tokenProgram: pk(3), mint: pk(4), destination: pk(5), amount: 6n, decimals: 7 },
    { type: "regrow", newRoot: root },
    { type: "setGuardian", guardianRoot: root },
    { type: "cancelRecovery" },
    { type: "proposeRecovery", newRoot: root },
  ];
  const seen = new Set(all.map((a) => toHex(digest(ctx, signed, a))));
  assert.equal(seen.size, all.length);
});
