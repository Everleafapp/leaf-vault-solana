/**
 * Devnet demo: create a vault (if needed), fund it, and withdraw with a hash-based signature.
 *
 *   npm run devnet -- --program <program id> [--mode auto|inline|staged]
 *
 * Uses throwaway files in ../.keys (git-ignored): devnet-payer.json (the fee payer, funded by airdrop),
 * demo-master.seed (a random master secret, created on first run) and demo-ledger.json (used leaves).
 * Devnet or a local test validator (--rpc http://127.0.0.1:8899) only: the script refuses any other cluster.
 */
import { existsSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { Connection, Keypair, LAMPORTS_PER_SOL, PublicKey, SystemProgram, Transaction, sendAndConfirmTransaction } from "@solana/web3.js";
import { FileLedger, treeId } from "@everleaf/quantum-kit/vault";
import { GENESIS, KIND_MAIN } from "../src/constants.js";
import { createIx } from "../src/instructions.js";
import { vaultAddress } from "../src/pda.js";
import { clusterTag, solanaSeed } from "../src/seed.js";
import { VaultKeys, signAction } from "../src/signer.js";
import { decodeVault } from "../src/state.js";
import { submitAction, type SubmitMode } from "../src/send.js";
import { fromHex, toHex } from "../src/bytes.js";

const arg = (name: string, def?: string) => {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : def;
};
const KEYS = new URL("../../../.keys/", import.meta.url).pathname;
const rpc = arg("rpc", "https://api.devnet.solana.com")!;
const programId = new PublicKey(arg("program") ?? process.env.LEAF_VAULT_PROGRAM_ID ?? "");
const mode = (arg("mode", "auto") as SubmitMode);

const connection = new Connection(rpc, "confirmed");
const genesis = await connection.getGenesisHash();
const local = /^http:\/\/(127\.0\.0\.1|localhost)[:/]/.test(rpc);
if (genesis !== GENESIS.devnet && !(local && genesis !== GENESIS.mainnet && genesis !== GENESIS.testnet)) {
  throw new Error(`not devnet or a local validator (genesis ${genesis}): this script never runs elsewhere`);
}
const cluster = clusterTag(genesis);

mkdirSync(KEYS, { recursive: true, mode: 0o700 });
const payer = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(KEYS + arg("payer", "devnet-payer.json")!, "utf8"))));
const tag = local ? "local" : "demo";
const masterPath = KEYS + `${tag}-master.seed`;
if (!existsSync(masterPath)) writeFileSync(masterPath, toHex(randomBytes(32)) + "\n", { mode: 0o600 });
const master = fromHex(readFileSync(masterPath, "utf8").trim());
const ledger = new FileLedger(KEYS + `${tag}-ledger.json`);

const keys = new VaultKeys(solanaSeed(master, cluster, programId));
const t0 = Date.now();
const firstRoot = keys.root(KIND_MAIN, 0);
console.log(`tree built in ${((Date.now() - t0) / 1000).toFixed(0)} s`);
const [vault] = vaultAddress(programId, cluster, firstRoot, keys.pubSeed);
console.log("program", programId.toBase58());
console.log("vault  ", vault.toBase58());

if (!(await connection.getAccountInfo(vault))) {
  const tx = new Transaction()
    .add(createIx(programId, vault, payer.publicKey, cluster, firstRoot, keys.pubSeed))
    .add(SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey: vault, lamports: 0.05 * LAMPORTS_PER_SOL }));
  console.log("create + fund", await sendAndConfirmTransaction(connection, tx, [payer], { commitment: "confirmed" }));
}
const state = decodeVault((await connection.getAccountInfo(vault))!.data);
if (state.epoch !== 0) throw new Error("this demo only signs with the first tree");
const leaf = await ledger.next(treeId(keys.pubSeed, KIND_MAIN, 0), state.nextLeaf);
const recipient = Keypair.generate().publicKey;
const signed = { leaf, expiresAt: BigInt(Math.floor(Date.now() / 1000) + 600), relayFee: 0n };
const action = { type: "withdrawSol", recipient, lamports: BigInt(0.01 * LAMPORTS_PER_SOL) } as const;
const { proof } = await signAction({ keys, ledger, cluster, programId, vault, epoch: 0, signed, action });
const res = await submitAction({ connection, relayer: payer, programId, vault, signed, action, proof, mode });
console.log(`withdraw 0.01 SOL with leaf ${leaf} (${res.mode}):`);
for (const s of res.signatures) console.log("  ", s);
console.log("recipient balance", (await connection.getBalance(recipient)) / LAMPORTS_PER_SOL, "SOL");
