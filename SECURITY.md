# Security

**The Leaf Vault for Solana is beta software. It has not been audited. It is not deployed on any public cluster.** Do not put
funds you cannot lose in it, and do not deploy it to mainnet before an independent audit.

## Reporting a vulnerability

Email **leaf@everleaf-app.xyz** with a description and, if you can, a failing test. Please do not open a public issue
for anything that could put funds at risk. We will answer within a few days.

## What the program guarantees, and what it does not

The program moves SOL or tokens only for an action whose digest is signed by an unused one-time key of the vault's
current tree. The digest binds the declared cluster, the program id, the vault, the tree and epoch, the leaf, an expiry,
the relayer fee and every field of the action. Replays fail because each region's leaf counter only goes up.

It does **not** protect against:

- **Reusing a one-time key off-chain.** A leaf that signs two different digests leaks enough to forge a third. The
  program refuses a leaf it has seen, but it cannot see a signature that was produced and never submitted. Clients must
  record a leaf as used before releasing its signature (the client's `signAction` does this through a ledger) and must
  never restore an old ledger.
- **One secret for two vaults.** Two vaults built from the same seed share keys. The client derives a separate seed per
  cluster and program (`client/src/seed.ts`); use it, and never reuse a seed across chains.
- **The upgrade authority.** While the program is upgradable, whoever holds its upgrade authority (an Ed25519 key) can
  replace the code. A production deployment must be made immutable after audit, or its authority held by a
  hash-based scheme.
- **The rest of Solana.** Validators, fee payers and RPC providers use Ed25519. Hash-based signatures protect the
  authorisation of spends from this vault, nothing else.
- **Token-2022 extensions.** Transfer hooks and other extensions that need extra accounts are not supported; a mint
  with a transfer fee delivers less than the signed amount.

## Quantum framing, honestly

WOTS+ and Merkle trees rely only on the preimage and second-preimage resistance of keccak256. Grover's algorithm
reduces that to about 128 bits of security against a quantum attacker, which is considered sufficient. No elliptic-curve
key can authorise a spend from a Leaf Vault, so Shor's algorithm does not apply to the vault's authorisation. That is
the whole claim: it is not a statement about Solana as a whole.

## Audit preparation

[docs/audit/](docs/audit/) lists the scope, the invariants the program must keep and the threat model, with open
questions for a reviewer.

## Known limitations

- Expiry uses the cluster's Clock sysvar, which can drift from wall time by seconds to minutes.
- The cluster tag is declared by whoever creates the vault; the program cannot read the genesis hash.
- A pending guardian recovery takes effect 7 days after it is proposed unless the main tree cancels it. Owners who
  set a guardian must watch their vault.
