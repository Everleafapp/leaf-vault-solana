# Scope

## In scope

| path | lines (2026-12-07) | what |
|---|---|---|
| `crates/leaf-wots/src/params.rs` | 42 | scheme constants |
| `crates/leaf-wots/src/hash.rs` | 106 | address words, tweakable keccak256 |
| `crates/leaf-wots/src/verify.rs` | 211 (half tests) | digits and checksum, chain completion, leaf compression, Merkle path |
| `programs/leaf-vault/src/digest.rs` | 230 | what is signed, per action |
| `programs/leaf-vault/src/instruction.rs` | 279 | instruction decoding |
| `programs/leaf-vault/src/processor.rs` | 414 | every handler, account checks, lamport moves, token CPI |
| `programs/leaf-vault/src/state.rs` | 201 | vault and buffer layout, PDA id |
| `programs/leaf-vault/src/params.rs`, `error.rs`, `lib.rs` | about 110 | vault constants, errors, entrypoint |

The on-chain program is these files only. `crates/leaf-wots/src/signer.rs` and `programs/leaf-vault/src/signer.rs`
are compiled only off-chain (tests and tools); review them as client code (key derivation, one-time use).

## Secondary scope (client)

`client/src/` (TypeScript): digests must match the program's byte for byte, the seed derivation must keep clusters and
programs apart, the signer must mark a leaf used before it releases a signature, and `wire.ts` must build valid v1
transactions (SIMD-0385). Cross-checked by `programs/leaf-vault/tests/client_vectors.rs`.

## Out of scope

- The keccak256 implementation (`sol_keccak256` syscall on-chain, `sha3` off-chain).
- The Solana runtime, SPL Token and Token-2022.
- The Everleaf Quantum Kit (separate repository), except where the client calls it.
- The EVM Leaf Vault, which shares the scheme but not the code.

## Build and test

```sh
cargo build-sbf                                       # Agave 4.x; target/deploy/leaf_vault.so
cargo test                                            # unit + litesvm program tests on the built .so
cargo test -p leaf-wots --features signer --release   # includes the property tests
cargo clippy --all-targets -- -D warnings
cd fuzz && cargo +nightly fuzz run verify_mutation    # also: verify_no_panic, checksum_domination, instruction_unpack
cd client && npm ci && npm test
```

A local-validator run (create, fund, inline v1 withdraw, staged withdraw) is recorded in `runs/`.

## Toolchain used

Rust 1.95.0, nightly for fuzzing, Agave 4.0.3 (CI) and 4.4.2 (local v1 run), solana-program 4.0.0, litesvm 0.13.1,
Node 20.19+.
