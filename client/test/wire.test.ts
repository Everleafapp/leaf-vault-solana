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

// ---- v1 (SIMD-0385) ----
import { createPublicKey, verify as ed25519Verify } from "node:crypto";
import { signedWireV1, v1ConfigBytes, v1MessageBytes, V1_VERSION_BYTE } from "../src/wire.js";

/** An independent reader written from the SIMD-0385 text, to check the writer field by field. */
function parseV1(b: Uint8Array) {
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let o = 0;
  const version = b[o++];
  const header = [b[o++], b[o++], b[o++]];
  const mask = dv.getUint32(o, true);
  o += 4;
  const lifetime = b.slice(o, (o += 32));
  const numIx = b[o++];
  const numAddr = b[o++];
  const addresses = Array.from({ length: numAddr }, () => b.slice(o, (o += 32)));
  let bits = 0;
  for (let m = mask; m; m >>= 1) bits += m & 1;
  const config = Array.from({ length: bits }, () => b.slice(o, (o += 4)));
  const headers = Array.from({ length: numIx }, () => {
    const h = { program: b[o], accounts: b[o + 1], dataLen: dv.getUint16(o + 2, true) };
    o += 4;
    return h;
  });
  const ixs = headers.map((h) => ({ program: h.program, accounts: [...b.slice(o, (o += h.accounts))], data: b.slice(o, (o += h.dataLen)) }));
  const signed = b.slice(0, o);
  const signatures = Array.from({ length: header[0] }, () => b.slice(o, (o += 64)));
  return { version, header, mask, lifetime, addresses, config, ixs, signed, signatures, trailing: b.length - o };
}

const spki = (pub: Uint8Array) => createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(pub)]), format: "der", type: "spki" });

test("v1: version byte 129, header, little-endian mask and lengths, signatures last", () => {
  const payer = Keypair.generate();
  const other = Keypair.generate();
  const program = new PublicKey(new Uint8Array(32).fill(3));
  const ro = Keypair.generate().publicKey;
  const ix = new TransactionInstruction({
    programId: program,
    keys: [
      { pubkey: other.publicKey, isSigner: true, isWritable: false },
      { pubkey: ro, isSigner: false, isWritable: false },
    ],
    data: Buffer.alloc(2600, 0xab),
  });
  const wire = signedWireV1([ix], payer, blockhash, { computeUnitLimit: 250_000, loadedAccountsDataSizeLimit: 4 << 20 }, [other]);
  const t = parseV1(wire);
  assert.equal(t.version, V1_VERSION_BYTE);
  assert.equal(V1_VERSION_BYTE, 0x80 | 1);
  assert.deepEqual(t.header, [2, 1, 2]); // 2 signers (1 read-only), 2 read-only unsigned (ro account, program)
  assert.equal(t.mask, 0b1100);
  assert.deepEqual([...t.config[0]], [0x90, 0xd0, 0x03, 0x00]); // 250,000 LE
  assert.deepEqual([...t.config[1]], [0x00, 0x00, 0x40, 0x00]); // 4 MiB LE
  assert.deepEqual([...t.lifetime], new Array(32).fill(7));
  assert.equal(t.addresses.length, 4);
  assert.deepEqual([...t.addresses[0]], [...payer.publicKey.toBytes()]);
  assert.deepEqual([...t.addresses[1]], [...other.publicKey.toBytes()]);
  assert.equal(t.ixs.length, 1);
  assert.equal(t.ixs[0].data.length, 2600);
  assert.deepEqual([...t.addresses[t.ixs[0].program]], [...program.toBytes()]);
  assert.equal(t.trailing, 0);
  assert.equal(t.signatures.length, 2);
  // Each signature signs everything before the signatures, version byte included.
  assert.deepEqual(Buffer.from(t.signed), Buffer.from(v1MessageBytes([ix], payer.publicKey, blockhash, { computeUnitLimit: 250_000, loadedAccountsDataSizeLimit: 4 << 20 })));
  assert.ok(ed25519Verify(null, t.signed, spki(payer.publicKey.toBytes()), t.signatures[0]));
  assert.ok(ed25519Verify(null, t.signed, spki(other.publicKey.toBytes()), t.signatures[1]));
  assert.ok(wire.length > 1232 && wire.length <= 4096);
});

test("v1: the same accounts and order as a legacy message of the same instructions", () => {
  const payer = Keypair.generate();
  const ix = SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey: Keypair.generate().publicKey, lamports: 5 });
  const legacy = new Transaction({ feePayer: payer.publicKey, recentBlockhash: blockhash }).add(ix).compileMessage();
  const t = parseV1(signedWireV1([ix], payer, blockhash));
  assert.deepEqual(t.addresses.map((a) => new PublicKey(a).toBase58()), legacy.accountKeys.map((k) => k.toBase58()));
  assert.deepEqual(t.header, [legacy.header.numRequiredSignatures, legacy.header.numReadonlySignedAccounts, legacy.header.numReadonlyUnsignedAccounts]);
  assert.deepEqual(t.ixs[0].accounts, legacy.instructions[0].accounts);
  assert.equal(t.mask, 0);
  assert.equal(t.config.length, 0);
});

test("v1 config: priority fee takes both bits and 8 bytes; heap size bounds; field order is bit order", () => {
  const all = v1ConfigBytes({ priorityFeeLamports: 5000n, computeUnitLimit: 1, loadedAccountsDataSizeLimit: 2, heapSize: 64 * 1024 });
  assert.equal(all.mask, 0b11111);
  assert.equal(all.values.length, 8 + 4 + 4 + 4);
  assert.deepEqual([...all.values.slice(0, 8)], [0x88, 0x13, 0, 0, 0, 0, 0, 0]);
  assert.deepEqual([...all.values.slice(16)], [0, 0, 1, 0]);
  assert.throws(() => v1ConfigBytes({ heapSize: 1000 }));
  assert.throws(() => v1ConfigBytes({ heapSize: 512 * 1024 }));
});

test("v1: size limit and 64-account limit", () => {
  const payer = Keypair.generate();
  const big = new TransactionInstruction({ programId: new PublicKey(new Uint8Array(32).fill(3)), keys: [], data: Buffer.alloc(4000) });
  assert.throws(() => signedWireV1([big], payer, blockhash), /above 4096/);
  const many = new TransactionInstruction({
    programId: new PublicKey(new Uint8Array(32).fill(3)),
    keys: Array.from({ length: 64 }, () => ({ pubkey: Keypair.generate().publicKey, isSigner: false, isWritable: false })),
    data: Buffer.alloc(1),
  });
  assert.throws(() => signedWireV1([many], payer, blockhash), /64 accounts/);
});
