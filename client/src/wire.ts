/**
 * Transactions larger than 1,232 bytes. @solana/web3.js 1.x refuses to serialise them, but an inline proof makes a
 * signed action about 2,800 bytes, which clusters with the 4,096-byte transaction size (SIMD-0296) accept. This file
 * serialises and signs a legacy transaction itself; everything else stays web3.js.
 */
import { createPrivateKey, sign as ed25519Sign } from "node:crypto";
import { Keypair, PublicKey, Transaction, type TransactionInstruction } from "@solana/web3.js";
import { concat, fromBase58 } from "./bytes.js";

export const CLASSIC_TX_LIMIT = 1232;
export const LARGE_TX_LIMIT = 4096;

function shortvec(n: number): Uint8Array {
  const out: number[] = [];
  for (;;) {
    let b = n & 0x7f;
    n >>= 7;
    if (n === 0) {
      out.push(b);
      return Uint8Array.from(out);
    }
    b |= 0x80;
    out.push(b);
  }
}

/** The wire bytes of a legacy message (header, keys, blockhash, instructions). */
export function messageBytes(ixs: TransactionInstruction[], feePayer: PublicKey, recentBlockhash: string): Uint8Array {
  const msg = new Transaction({ feePayer, recentBlockhash }).add(...ixs).compileMessage();
  const parts: Uint8Array[] = [
    Uint8Array.of(msg.header.numRequiredSignatures, msg.header.numReadonlySignedAccounts, msg.header.numReadonlyUnsignedAccounts),
    shortvec(msg.accountKeys.length),
    ...msg.accountKeys.map((k) => k.toBytes()),
    fromBase58(msg.recentBlockhash),
    shortvec(msg.instructions.length),
  ];
  // compileMessage keeps instruction order; take the data from the originals (no base58 round trip).
  for (const [i, ix] of msg.instructions.entries()) {
    const data = new Uint8Array(ixs[i].data);
    parts.push(Uint8Array.of(ix.programIdIndex), shortvec(ix.accounts.length), Uint8Array.from(ix.accounts), shortvec(data.length), data);
  }
  return concat(...parts);
}

function signEd25519(message: Uint8Array, signer: Keypair): Uint8Array {
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(signer.secretKey.subarray(0, 32))]);
  return new Uint8Array(ed25519Sign(null, message, createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" })));
}

/** A signed wire transaction of any size up to LARGE_TX_LIMIT. Signers are matched to the message's signer keys. */
export function signedWire(ixs: TransactionInstruction[], feePayer: Keypair, recentBlockhash: string, others: Keypair[] = []): Uint8Array {
  const message = messageBytes(ixs, feePayer.publicKey, recentBlockhash);
  const numSigners = message[0];
  if (message[3] & 0x80) throw new Error("more than 127 accounts");
  const keysStart = 4; // header (3) + one-byte account count
  const signers = [feePayer, ...others];
  const sigs: Uint8Array[] = [];
  for (let i = 0; i < numSigners; i++) {
    const key = message.subarray(keysStart + 32 * i, keysStart + 32 * i + 32);
    const kp = signers.find((s) => Buffer.from(s.publicKey.toBytes()).equals(Buffer.from(key)));
    if (!kp) throw new Error(`missing signer ${new PublicKey(key).toBase58()}`);
    sigs.push(signEd25519(message, kp));
  }
  const wire = concat(shortvec(numSigners), ...sigs, message);
  if (wire.length > LARGE_TX_LIMIT) throw new Error(`transaction is ${wire.length} bytes, above ${LARGE_TX_LIMIT}`);
  return wire;
}
