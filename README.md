# Leaf Vault for Solana

A Solana program that holds SOL and SPL tokens and moves them **only** with a hash-based one-time signature: WOTS+ over
keccak256 (w = 16, 67 chains) under a Merkle tree of 4,096 one-time keys. It is the Solana member of the Leaf Vault
family and uses the same scheme, byte for byte, as the EVM Leaf Vault and the
[Everleaf Quantum Kit](https://github.com/Everleafapp/quantum-kit), which signs for it.

> **Beta. Not audited. Devnet and local validators only.** Do not put real funds in it. See [SECURITY.md](SECURITY.md).

## Why

A normal Solana account is controlled by an Ed25519 key, which a large enough quantum computer could break with Shor's
algorithm. A Leaf Vault is controlled only by one-time hash-based signatures, whose security rests on keccak256
(about 128 bits against Grover's algorithm). That protects who can spend from the vault. It does not make the rest of
Solana quantum-safe: fee payers, validators and program upgrade authorities still use Ed25519.

## How it works

- **Vault.** One program-owned PDA per vault, `["vault", keccak256(label || cluster || first_root || pub_seed)]`. It
  holds the vault's SOL and owns its token accounts (usually its associated token accounts). Its address is known before
  it exists, so it can receive deposits first; the first root is part of the address, so nobody can create it with
  another tree.
- **Signing.** Every action is a digest that binds the cluster tag, program, vault, tree and epoch, leaf, expiry,
  relayer fee and every field of the action. One leaf of the tree signs it; the program finishes the 67 hash chains,
  rebuilds the leaf, walks the 12-node path and compares with the stored root.
- **One use per leaf.** Leaves must strictly increase (skipping forward is allowed); a replay fails with `LeafUsed`.
  Leaves 4080..4095 are reserved for management (regrow, guardian), as on EVM.
- **Actions.** WithdrawSol, TransferToken (SPL Token and Token-2022, `TransferChecked`), Regrow (new tree), SetGuardian,
  ProposeRecovery (guardian tree, 7-day delay), CancelRecovery, ExecuteRecovery (anyone, after the delay).
- **Relayers.** Anyone can submit a signed action and pay the fees; the signature authorises, not the submitter. The
  vault pays the relayer exactly the signed `relay_fee`.
- **Transaction size.** A signature plus path is 2,528 bytes. An inline action is one v1 transaction (SIMD-0385,
  up to 4,096 bytes): 2,808 bytes for a WithdrawSol. Where a cluster or RPC does not take v1 transactions, the relayer
  stages the proof into its own buffer in three classic transactions and the action reads it (staged). The client's
  `auto` mode tries inline first and falls back to staged.

Full design, parameters and the reasons for them: [docs/DESIGN.md](docs/DESIGN.md).

## Measured cost

| | |
|---|---|
| Verification | 156 CU per chain step + about 12,850 CU fixed |
| WithdrawSol, average digest | about 94,750 CU |
| WithdrawSol, worst-case digest | about 167,300 CU (under the 200,000 default) |
| Staged WithdrawSol on a local validator | 103,649 CU, 4 transactions of at most 1,232 bytes |
| Inline WithdrawSol on a local Agave 4.4.2 validator | one 2,808-byte v1 transaction, 99,430 CU ([runs/](runs/)) |

## Layout

```text
crates/leaf-wots/        the WOTS+ verifier and signer, no_std, shared with other Everleaf Solana programs
programs/leaf-vault/     the program (native, solana-program 4.0.0)
  src/                   params, hash, wots (from leaf-wots), digest, state, instruction, processor, signer (off-chain)
  tests/                 litesvm program tests, compute measurement, client cross-check
client/                  TypeScript client (@solana/web3.js 1.98.4 + Everleaf Quantum Kit)
  src/                   pda, digest, instructions, seed, signer, state, wire, send
  scripts/               gen-vectors.ts (cross-check vectors), devnet.ts (demo)
tests/vectors/           reference vectors and client-signed actions
docs/DESIGN.md           the design
docs/audit/              audit preparation: scope, invariants, threat model
fuzz/                    cargo-fuzz targets (verifier, checksum, instruction decoder)
runs/                    dated local-validator runs
ci/github-actions.yml    CI workflow (copy to .github/workflows/ to enable)
```

## Build and test

Requires Rust 1.95, the Solana CLI (Agave 4.0.3, for `cargo build-sbf`) and Node 20.19 or later.

```sh
cargo build-sbf            # builds target/deploy/leaf_vault.so
cargo test                 # Rust unit tests + program tests on litesvm (needs the .so)
cargo test --test compute -- --nocapture   # prints the compute table

cd client
npm ci
npm test                   # client tests, including the committed cross-check vectors
npm run vectors            # regenerate tests/vectors/client-actions.json (a few minutes)
```

## Using the client

```ts
import { Connection, Keypair } from "@solana/web3.js";
import { FileLedger } from "@everleaf/quantum-kit/vault";
import { VaultKeys, clusterTag, solanaSeed, vaultAddress, signAction, submitAction } from "./client/src/index.js";

const connection = new Connection("https://api.devnet.solana.com", "confirmed");
const cluster = clusterTag(await connection.getGenesisHash());
// Never use a master secret directly: derive one seed per cluster and program.
const keys = new VaultKeys(solanaSeed(master, cluster, programId));
const [vault] = vaultAddress(programId, cluster, keys.root(0, 0), keys.pubSeed);

const ledger = new FileLedger("leaf-ledger.json"); // records each leaf before it signs
const signed = { leaf: 0, expiresAt: BigInt(Math.floor(Date.now() / 1000) + 600), relayFee: 0n };
const action = { type: "withdrawSol", recipient, lamports: 10_000_000n } as const;
const { proof } = await signAction({ keys, ledger, cluster, programId, vault, epoch: 0, signed, action });
await submitAction({ connection, relayer, programId, vault, signed, action, proof, mode: "auto" });
```

`client/scripts/devnet.ts` runs this end to end with throwaway keys in `.keys/` (git-ignored).

## Deployment status

- **Devnet: not deployed yet** (checked 2026-12-07). The devnet RPC faucet is closed ("Request test SOL at
  faucet.solana.com", which needs a person) and the public airdrop was rate-limited, so no throwaway deployer could be
  funded. To deploy, fund a throwaway keypair and run
  `solana program deploy target/deploy/leaf_vault.so -u devnet --keypair <payer>`, then
  `cd client && npm run devnet -- --program <program id>`.
- **Local validator (Agave 4.4.2):** deployed and exercised end to end (create, fund, inline v1 withdraw, staged
  withdraw) with `client/scripts/devnet.ts --rpc http://127.0.0.1:8899`; see
  [runs/2026-12-07-local-validator-v1.md](runs/2026-12-07-local-validator-v1.md).
- **Mainnet: no.** Not before an independent audit, and then only as an immutable program.

## Prior art

The Solana Winternitz vault by Dean Little (2025, MIT, now under blueshift-gg on GitHub) showed a Winternitz-controlled
PDA on Solana using the keccak syscall. This vault takes from it the idea of deriving the vault address from the key
commitment, and differs by keeping a tree of 4,096 keys per vault, full 256-bit hashes with a checksum, guardian
recovery and SPL tokens. See [docs/DESIGN.md](docs/DESIGN.md#12-prior-art-and-credits).

## License

MIT. See [LICENSE](LICENSE).
