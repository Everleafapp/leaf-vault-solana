# Threat model

## Assets

SOL held by vault PDAs and tokens in token accounts they own; the right to change a vault's root.

## Actors

| actor | can | cannot (by design) |
|---|---|---|
| owner | sign actions with unused leaves of the current tree | |
| relayer | submit any signed action, choose fee payer, choose staged or inline | change any signed field; earn more than the signed fee |
| guardian | propose a new main root, effective after 7 days | act faster than the delay; override a main-tree cancel |
| any user | create a vault for any (cluster, root, seed), execute a ready recovery, send to any address | spend from a vault |
| classical-key holder, including a quantum attacker breaking Ed25519 | sign as any Ed25519 key | authorise a vault spend (no Ed25519 key does) |
| upgrade authority | replace the program while it is upgradable | (nothing: it can do anything; see below) |

## Attacks and answers

| attack | answer |
|---|---|
| Replay a signature | counter goes up before the transfer (invariant 6) |
| Replay on another cluster, program or vault | cluster tag, program id and vault are in the digest |
| Replay after a regrow | epoch is in the digest and every hash address |
| Push a signature forward into another digest | checksum chains (DESIGN section 13) |
| Forge from two signatures of one leaf | program refuses a used leaf; the client marks a leaf used before signing. Off-chain reuse (two signatures produced, neither submitted) is not detectable on-chain |
| Front-run a submitted action | the front-runner can only submit the same action and earn the same fee |
| Grief with an expired or invalid action | it fails; the relayer pays the fee |
| Drain via relay fee | the fee is signed |
| Close the vault through rent | the rent floor (invariant 10) |
| Swap the token program for a malicious one | only SPL Token and Token-2022 ids are accepted |
| Pre-create the vault address with another tree | the first root and seed are in the PDA id |
| Pre-fund then race the creation | `create_pda` tops up an address that already holds lamports |
| Write into another relayer's buffer | buffer PDA includes the relayer; the relayer must sign |
| Guardian takeover | 7-day public delay; any main-tree management action cancels |
| Quantum attacker on Ed25519 | can take the relayer's fee payer or the upgrade authority, not the vault's authorisation |

## Outside the program's control

- **Upgrade authority.** While the program is upgradable its Ed25519 upgrade authority can replace it. A production
  deployment must be immutable, or have its authority held by a hash-based scheme (see the `solana-upgrade-guard`
  repository of this organisation).
- **Cluster tag.** Declared at creation; the program cannot read the genesis hash.
- **Clock.** Expiry and the recovery delay use the Clock sysvar.
- **Token-2022 extensions.** Transfer hooks are not supported (no extra accounts are passed); transfer fees deliver less
  than the signed amount.

## Open questions for a reviewer

1. *Source token account.* TransferToken signs the mint, destination, amount and decimals but not the source token
   account; the relayer picks any token account the vault owns for that mint. With one account per mint (the
   associated token account) this does not matter; with several, the relayer chooses which one is debited. Should the
   source be signed?
2. *Guardian epoch overflow.* `guardian_epoch` is a u32 incremented by SetGuardian; 2^32 management signatures are
   not reachable in practice, and the release profile sets `overflow-checks = true`, so an overflow would abort the
   transaction rather than wrap. Is that the behaviour wanted?
3. *v1 transactions.* The client's inline path sends v1 transactions (SIMD-0385), which are new; the program itself
   does not depend on the format, but relayers should keep the staged path as a fallback.
