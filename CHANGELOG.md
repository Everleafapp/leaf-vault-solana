# Changelog

## 0.1.0 (beta, devnet only, not audited)

- Program: vault PDA holding SOL and owning SPL Token / Token-2022 accounts; instructions Create, WithdrawSol,
  TransferToken, Regrow, SetGuardian, CancelRecovery, ProposeRecovery, ExecuteRecovery, StageSig, CloseBuffer.
- Scheme: WOTS+ over keccak256, w = 16, 67 chains, Merkle tree of 4,096 leaves with 16 reserved for management,
  identical to the EVM Leaf Vault and the Everleaf Quantum Kit.
- Solana digests with a domain tag, cluster, program, vault, tree, leaf, expiry and relay fee.
- Inline proofs for 4,096-byte transactions and staged proofs for classic 1,232-byte transactions.
- Rust unit tests, litesvm program tests, compute measurements, and cross-check vectors signed by the TypeScript
  client with the Quantum Kit.
- TypeScript client: PDAs, digests, instruction builders, per-cluster seed derivation, signing with a leaf ledger,
  large-transaction serialisation and submission.
