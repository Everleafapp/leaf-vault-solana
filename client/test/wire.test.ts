import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction } from "@solana/web3.js";
import { messageBytes, signedWire } from "../src/wire.js";

const blockhash = new PublicKey(new Uint8Array(32).fill(7)).toBase58();

test("small transactions serialise exactly as web3.js does", () => {
  const payer = Keypair.generate();
  const ix = SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey: Keypair.generate().publicKey, lamports: 5 });
  const tx = new Transaction({ feePayer: payer.publicKey, recentBlockhash: blockhash }).add(ix);
  tx.sign(payer);
  assert.deepEqual(Buffer.from(messageBytes([ix], payer.publicKey, blockhash)), tx.serializeMessage());
  assert.deepEqual(Buffer.from(signedWire([ix], payer, blockhash)), tx.serialize());
});

test("large transactions up to 4,096 bytes are built and signed", () => {
  const payer = Keypair.generate();
  const ix = new TransactionInstruction({ programId: new PublicKey(new Uint8Array(32).fill(3)), keys: [], data: Buffer.alloc(2600, 1) });
  const wire = signedWire([ix], payer, blockhash);
  assert.ok(wire.length > 1232 && wire.length < 4096);
  // shortvec length prefix of 2,600 is two bytes
  const big = new TransactionInstruction({ programId: ix.programId, keys: [], data: Buffer.alloc(4000) });
  assert.throws(() => signedWire([big], payer, blockhash), /above 4096/);
});
