import { test } from "node:test";
import assert from "node:assert/strict";
import { PublicKey, SystemProgram } from "@solana/web3.js";
import { closeBufferIx, createIx, executeRecoveryIx, signedIx, stageIxs } from "../src/instructions.js";
import { bufferAddress } from "../src/pda.js";
import { PROOF_BYTES, TOKEN_PROGRAM_ID } from "../src/constants.js";

const pk = (b: number) => new PublicKey(new Uint8Array(32).fill(b));
const PROGRAM = pk(1);
const VAULT = pk(2);
const RELAYER = pk(3);
const signed = { leaf: 4080, expiresAt: -1n, relayFee: 99n };
const proof = Uint8Array.from({ length: PROOF_BYTES }, (_, i) => i & 0xff);

test("create carries cluster, root and seed", () => {
  const ix = createIx(PROGRAM, VAULT, RELAYER, new Uint8Array(32).fill(7), new Uint8Array(32).fill(8), new Uint8Array(32).fill(9));
  assert.equal(ix.data.length, 97);
  assert.equal(ix.data[0], 0);
  assert.ok(ix.keys[2].pubkey.equals(SystemProgram.programId));
});

test("signed inline withdraw: header, proof, args, accounts", () => {
  const to = pk(4);
  const ix = signedIx({ programId: PROGRAM, vault: VAULT, relayer: RELAYER, signed, proof, action: { type: "withdrawSol", recipient: to, lamports: 5n } });
  assert.equal(ix.data.length, 1 + 4 + 8 + 8 + 1 + PROOF_BYTES + 8);
  assert.equal(ix.data[0], 1);
  assert.equal(ix.data.readUInt32LE(1), 4080);
  assert.equal(ix.data.readBigInt64LE(5), -1n);
  assert.equal(ix.data.readBigUInt64LE(13), 99n);
  assert.equal(ix.data[21], 0);
  assert.equal(ix.data.readBigUInt64LE(22 + PROOF_BYTES), 5n);
  assert.deepEqual(ix.keys.map((k) => k.pubkey.toBase58()), [VAULT, RELAYER, PROGRAM, to].map((k) => k.toBase58()));
  assert.ok(ix.keys[1].isSigner && ix.keys[3].isWritable);
});

test("signed buffered token transfer names the relayer's buffer and the token accounts", () => {
  const ix = signedIx({
    programId: PROGRAM,
    vault: VAULT,
    relayer: RELAYER,
    signed,
    source: pk(5),
    action: { type: "transferToken", tokenProgram: TOKEN_PROGRAM_ID, mint: pk(6), destination: pk(7), amount: 10n, decimals: 6 },
  });
  assert.equal(ix.data.length, 22 + 9);
  assert.equal(ix.data[21], 1);
  assert.ok(ix.keys[2].pubkey.equals(bufferAddress(PROGRAM, VAULT, RELAYER)[0]));
  assert.deepEqual(ix.keys.slice(3).map((k) => k.pubkey.toBase58()), [TOKEN_PROGRAM_ID, pk(5), pk(6), pk(7)].map((k) => k.toBase58()));
  assert.throws(() =>
    signedIx({ programId: PROGRAM, vault: VAULT, relayer: RELAYER, signed, action: { type: "transferToken", tokenProgram: TOKEN_PROGRAM_ID, mint: pk(6), destination: pk(7), amount: 1n, decimals: 6 } }),
  );
});

test("management actions carry only their root", () => {
  const root = new Uint8Array(32).fill(0xab);
  for (const [type, tag] of [["regrow", 3], ["proposeRecovery", 6]] as const) {
    const ix = signedIx({ programId: PROGRAM, vault: VAULT, relayer: RELAYER, signed, action: { type, newRoot: root } });
    assert.equal(ix.data[0], tag);
    assert.deepEqual(Uint8Array.from(ix.data.subarray(22)), root);
    assert.equal(ix.keys.length, 3);
  }
  const cancel = signedIx({ programId: PROGRAM, vault: VAULT, relayer: RELAYER, signed, action: { type: "cancelRecovery" } });
  assert.equal(cancel.data.length, 22);
});

test("staging splits a proof into three classic-size chunks", () => {
  const ixs = stageIxs(PROGRAM, VAULT, RELAYER, proof);
  assert.equal(ixs.length, 3);
  assert.deepEqual(ixs.map((i) => i.data.readUInt16LE(1)), [0, 900, 1800]);
  assert.equal(ixs.reduce((n, i) => n + i.data.length - 3, 0), PROOF_BYTES);
  assert.equal(closeBufferIx(PROGRAM, VAULT, RELAYER).data[0], 9);
  assert.equal(executeRecoveryIx(PROGRAM, VAULT).data[0], 7);
});
