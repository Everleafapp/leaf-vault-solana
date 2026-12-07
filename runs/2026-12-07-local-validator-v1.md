# 2026-12-07: local validator, Agave 4.4.2, v1 inline and staged withdrawals

Setup: `solana-test-validator` 4.4.2 (all features active, fresh ledger), the program built with `cargo build-sbf`
from this commit and loaded with `--bpf-program`, a throwaway fee payer funded by the local validator's own airdrop,
a random master secret (not kept). Script: `client/scripts/devnet.ts --rpc http://127.0.0.1:8899`.

| step | mode | transaction | format | bytes | compute units |
|---|---|---|---|---|---|
| create + fund 0.05 SOL | | 1 | legacy | | |
| WithdrawSol 0.01 SOL, leaf 0 | `inline` | 1 | v1 (version byte 129) | 2,808 | 99,430 |
| WithdrawSol 0.01 SOL, leaf 1 | `auto` (chose inline) | 1 | v1 | 2,808 | 85,395 |
| WithdrawSol 0.01 SOL, leaf 2 | `staged` | StageSig x3 | legacy | 1,173 / 1,173 / 1,001 | 9,038 / 4,913 / 4,913 |
| | | action | legacy | 339 | 91,960 (incl. ComputeBudget) |

Every recipient received 0.01 SOL. Bytes and compute units are from `getTransaction` (`maxSupportedTransactionVersion:
1`) on the same validator. Compute differs between the two inline runs because the verifier's work depends on the
digest (DESIGN section 2).

Cluster status, read the same day with the Agave 4.4.2 CLI (`solana feature status --display-all`): feature
`txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL` ("SIMD-0385: Transaction V1") is active on mainnet since epoch 1035
(slot 447,120,000) and on devnet since epoch 1140 (slot 492,480,000). Nothing was sent to either.

Not done: a devnet deployment (needs devnet SOL from a faucet that requires a person).
