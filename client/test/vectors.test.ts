/** The committed client vectors (tests/vectors/client-actions.json) still match this client and the Quantum Kit. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { PublicKey } from "@solana/web3.js";
import { pubSeedOf, verify } from "@everleaf/quantum-kit/wots";
import { createIx } from "../src/instructions.js";
import { vaultAddress, vaultId } from "../src/pda.js";
import { solanaSeed } from "../src/seed.js";
import { digest } from "../src/digest.js";
import { fromHex, toHex } from "../src/bytes.js";
import { SIG_BYTES } from "../src/constants.js";

const v = JSON.parse(readFileSync(new URL("../../../tests/vectors/client-actions.json", import.meta.url), "utf8"));
const programId = new PublicKey(fromHex(v.programId));
const cluster = fromHex(v.cluster);

test("seed, public seed, vault id and address", () => {
  assert.equal(toHex(solanaSeed(fromHex(v.master), cluster, programId)), v.solanaSeed);
  assert.equal(toHex(pubSeedOf(fromHex(v.solanaSeed))), v.pubSeed);
  assert.equal(toHex(vaultId(cluster, fromHex(v.firstRoot), fromHex(v.pubSeed))), v.vaultId);
  const [vault, bump] = vaultAddress(programId, cluster, fromHex(v.firstRoot), fromHex(v.pubSeed));
  assert.equal(toHex(vault.toBytes()), v.vault);
  assert.equal(bump, v.bump);
  const ix = createIx(programId, vault, new PublicKey(new Uint8Array(32).fill(0x55)), cluster, fromHex(v.firstRoot), fromHex(v.pubSeed));
  assert.equal(toHex(ix.data), v.createData);
});

test("every step's proof verifies under its tree with the kit's verifier", () => {
  const roots: Record<string, string> = { "0/0": v.firstRoot, "1/1": v.guardianRoot, "0/1": v.newRoot };
  assert.equal(v.steps.length, 6);
  for (const s of v.steps) {
    const data = fromHex(s.data);
    const proof = data.subarray(22, 22 + 2528);
    const path = Array.from({ length: 12 }, (_, h) => proof.subarray(SIG_BYTES + 32 * h, SIG_BYTES + 32 * h + 32));
    const ok = verify(
      { sig: proof.subarray(0, SIG_BYTES), leafIndex: s.leaf, authPath: path },
      fromHex(s.digest),
      fromHex(roots[`${s.kind}/${s.epoch}`]),
      { pubSeed: fromHex(v.pubSeed), kind: s.kind, epoch: s.epoch },
    );
    assert.ok(ok, s.name);
  }
});

test("the first withdraw's digest is recomputed exactly", () => {
  const s = v.steps[0];
  const d = digest(
    { cluster, programId, vault: new PublicKey(fromHex(v.vault)), epoch: 0 },
    { leaf: 0, expiresAt: BigInt(v.expiresAt), relayFee: 0n },
    { type: "withdrawSol", recipient: new PublicKey(fromHex(v.recipient)), lamports: 500_000_000n },
  );
  assert.equal(toHex(d), s.digest);
});
