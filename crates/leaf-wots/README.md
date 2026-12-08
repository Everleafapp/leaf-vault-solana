# leaf-wots

WOTS+ one-time signatures over keccak256 (n = 32, w = 16, 67 chains) under a height-12 Merkle tree of 4,096 keys: the
Leaf Vault scheme, as used by the Solana Leaf Vault, the EVM Leaf Vault and the Everleaf Quantum Kit.

> **Beta. Not audited.**

- `verify` (no_std, no allocation beyond one 2.2 KB buffer): checks a 2,528-byte proof (signature + authentication
  path) for a 32-byte digest against a stored root. On Solana, keccak256 is the `sol_keccak256` syscall; a verification
  costs about 156 CU per chain step plus a fixed part (see the repository README).
- `signer` (feature `signer`, std, off-chain only): key derivation, tree building and signing. Keys are derived under a
  **domain** string, so two programs using the same secret never share one-time keys. The Leaf Vault's domain is
  `everleaf/leafvault/v1/`; pick a new one for every new use.

Use it from another repository as a git dependency pinned to a commit:

```toml
[dependencies]
leaf-wots = { git = "https://github.com/Everleafapp/leaf-vault-solana", rev = "<commit>" }

[target.'cfg(not(target_os = "solana"))'.dependencies]
leaf-wots = { git = "https://github.com/Everleafapp/leaf-vault-solana", rev = "<commit>", features = ["signer"] }
```

A one-time key that signs two different digests leaks enough to forge a third. The verifier cannot see that; the
program using it must refuse a used leaf, and the signer must record a leaf as used before releasing a signature.

The scheme, the reasons for its parameters and why the missing-checksum flaw of early Solana Winternitz code does not
apply: [docs/DESIGN.md](https://github.com/Everleafapp/leaf-vault-solana/blob/main/docs/DESIGN.md), sections 2 and 13. MIT licence.
