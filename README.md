# Leaf Vault for Solana

A Solana program that holds SOL and SPL tokens and moves them only with a hash-based one-time signature
(WOTS+ over keccak256, under a Merkle tree of 4,096 one-time keys). It is the Solana member of the Leaf Vault family.

**Status: beta, not audited, devnet only.** Do not put real funds in it.

Work in progress: see `docs/DESIGN.md` for the design.
