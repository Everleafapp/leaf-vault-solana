# Changelog

## 0.2.0 (beta, not audited, 2026-12-07)

- Client: inline actions are sent as v1 transactions (SIMD-0385, version byte 129, up to 4,096 bytes), with the
  compute unit and loaded-accounts limits in the v1 config fields. Tested against an independent parser and on a local
  Agave 4.4.2 validator (`runs/`). `auto` falls back to staged when a cluster refuses v1.
- New `crates/leaf-wots`: the WOTS+ verifier (no_std) and signer (feature `signer`), with domain-separated key
  derivation so other programs never share one-time keys with the vault. The program now uses it; vault behaviour and
  keys are unchanged.
- Property tests and cargo-fuzz targets for the verifier, the checksum and the instruction decoder.
- docs/DESIGN.md section 13: why the missing-checksum flaw of solana-winternitz 0.1.x does not apply.
- docs/audit/: scope, invariants and threat model for a reviewer.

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
