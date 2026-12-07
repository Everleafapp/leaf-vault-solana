/**
 * Wire transactions built by hand, because @solana/web3.js 1.x neither serialises transactions above 1,232 bytes nor
 * knows the v1 format. An inline proof makes a signed action about 2,800 bytes; only a v1 transaction (SIMD-0385) may
 * be that large (4,096 bytes, SIMD-0296). `signedWire` builds a legacy transaction (classic sizes, kept for tools
 * and comparison tests); `signedWireV1` builds the v1 transaction the inline path sends.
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

/**
 * Transaction format v1 (SIMD-0385, version byte 129). It is the only format the 4,096-byte size (SIMD-0296) applies
 * to: legacy and v0 transactions stay at 1,232 bytes. Layout, as in the SIMD and the Solana SDK's
 * `solana_message::v1` serializer (checked 2026-12-07):
 *
 *   VersionByte u8 (129) | LegacyHeader (u8, u8, u8) | TransactionConfigMask u32 LE | LifetimeSpecifier [u8; 32]
 *   | NumInstructions u8 | NumAddresses u8 | Addresses [[u8; 32]] | ConfigValues [[u8; 4]] (one per mask bit)
 *   | InstructionHeaders [(programIndex u8, numAccounts u8, dataLen u16 LE)]
 *   | InstructionPayloads [accountIndexes || data] | Signatures [[u8; 64]] (num_required_signatures, no length prefix)
 *
 * Each signature signs every byte before the Signatures field (version byte included). No address lookup tables;
 * compute budget requests go in the config values instead of ComputeBudget instructions (which v1 ignores).
 */
export const V1_VERSION_BYTE = 129;

export interface V1Config {
  /** Total priority fee in lamports (mask bits 0 and 1, u64 LE). */
  priorityFeeLamports?: bigint;
  /** Compute unit limit (mask bit 2, u32 LE). Unset means 0 in v1: set it for any real instruction. */
  computeUnitLimit?: number;
  /** Loaded accounts data size limit in bytes (mask bit 3, u32 LE). Unset means 0 in v1: set it. */
  loadedAccountsDataSizeLimit?: number;
  /** Heap size in bytes (mask bit 4, u32 LE), a multiple of 1,024 in [32 KiB, 256 KiB]. */
  heapSize?: number;
}

function u32le(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new Error(`not a u32: ${n}`);
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
}

function u64le(n: bigint): Uint8Array {
  if (n < 0n || n >= 1n << 64n) throw new Error("not a u64");
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, true);
  return b;
}

/** The mask and the config values, in bit order. */
export function v1ConfigBytes(c: V1Config): { mask: number; values: Uint8Array } {
  let mask = 0;
  const parts: Uint8Array[] = [];
  if (c.priorityFeeLamports !== undefined) {
    mask |= 0b11;
    parts.push(u64le(c.priorityFeeLamports));
  }
  if (c.computeUnitLimit !== undefined) {
    mask |= 1 << 2;
    parts.push(u32le(c.computeUnitLimit));
  }
  if (c.loadedAccountsDataSizeLimit !== undefined) {
    mask |= 1 << 3;
    parts.push(u32le(c.loadedAccountsDataSizeLimit));
  }
  if (c.heapSize !== undefined) {
    if (c.heapSize % 1024 !== 0 || c.heapSize < 32 * 1024 || c.heapSize > 256 * 1024) throw new Error("heap size must be a multiple of 1 KiB in [32 KiB, 256 KiB]");
    mask |= 1 << 4;
    parts.push(u32le(c.heapSize));
  }
  return { mask, values: concat(...parts) };
}

/** The bytes every signer signs: version byte and the v1 message. */
export function v1MessageBytes(ixs: TransactionInstruction[], feePayer: PublicKey, recentBlockhash: string, config: V1Config = {}): Uint8Array {
  const msg = new Transaction({ feePayer, recentBlockhash }).add(...ixs).compileMessage();
  if (msg.accountKeys.length > 64) throw new Error("v1 transactions take at most 64 accounts");
  if (ixs.length > 64) throw new Error("v1 transactions take at most 64 instructions");
  const { mask, values } = v1ConfigBytes(config);
  const headers: Uint8Array[] = [];
  const payloads: Uint8Array[] = [];
  for (const [i, ix] of msg.instructions.entries()) {
    const data = new Uint8Array(ixs[i].data);
    if (data.length > 0xffff) throw new Error("instruction data above 65,535 bytes");
    if (ix.accounts.length > 255) throw new Error("more than 255 accounts in one instruction");
    const h = new Uint8Array(4);
    h[0] = ix.programIdIndex;
    h[1] = ix.accounts.length;
    new DataView(h.buffer).setUint16(2, data.length, true);
    headers.push(h);
    payloads.push(Uint8Array.from(ix.accounts), data);
  }
  return concat(
    Uint8Array.of(V1_VERSION_BYTE, msg.header.numRequiredSignatures, msg.header.numReadonlySignedAccounts, msg.header.numReadonlyUnsignedAccounts),
    u32le(mask),
    fromBase58(msg.recentBlockhash),
    Uint8Array.of(msg.instructions.length, msg.accountKeys.length),
    ...msg.accountKeys.map((k) => k.toBytes()),
    values,
    ...headers,
    ...payloads,
  );
}

/** A signed v1 wire transaction, up to LARGE_TX_LIMIT bytes. */
export function signedWireV1(ixs: TransactionInstruction[], feePayer: Keypair, recentBlockhash: string, config: V1Config = {}, others: Keypair[] = []): Uint8Array {
  const message = v1MessageBytes(ixs, feePayer.publicKey, recentBlockhash, config);
  const numSigners = message[1];
  const keysStart = 1 + 3 + 4 + 32 + 2;
  const signers = [feePayer, ...others];
  const sigs: Uint8Array[] = [];
  for (let i = 0; i < numSigners; i++) {
    const key = message.subarray(keysStart + 32 * i, keysStart + 32 * i + 32);
    const kp = signers.find((s) => Buffer.from(s.publicKey.toBytes()).equals(Buffer.from(key)));
    if (!kp) throw new Error(`missing signer ${new PublicKey(key).toBase58()}`);
    sigs.push(signEd25519(message, kp));
  }
  const wire = concat(message, ...sigs);
  if (wire.length > LARGE_TX_LIMIT) throw new Error(`transaction is ${wire.length} bytes, above ${LARGE_TX_LIMIT}`);
  return wire;
}
