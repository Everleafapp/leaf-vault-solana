# Leaf Vault for Solana: design

This document fixes the design before the code. Numbers marked *measured* come from the program tests
(`programs/leaf-vault/tests/compute.rs`) and are refreshed when the code changes.

## 1. Goal

A vault that holds SOL and SPL tokens and moves them **only** when a hash-based one-time signature authorises the exact
action. No Ed25519 key can move the funds: not the creator's, not the relayer's, not an upgrade authority's
(see section 10 for the upgrade authority caveat on devnet). It is the Solana member of the Leaf Vault family, whose EVM
contract (`LeafVault.sol` + `LeafVerifier.sol`) and TypeScript signer (Everleaf Quantum Kit) already exist.

## 2. Signature scheme: same as the EVM Leaf Vault

We keep the EVM scheme byte for byte, so the Quantum Kit's `wots` module signs for Solana unchanged and one audit of the
scheme covers both chains.

| | |
|---|---|
| Hash | keccak256, n = 32 bytes (the `sol_keccak256` syscall on-chain) |
| Winternitz parameter | w = 16: 64 message digits + 3 checksum digits = 67 chains of 15 steps |
| Signature | 67 x 32 = 2,144 bytes |
| Tree | height 12, 4,096 leaves, authentication path 12 x 32 = 384 bytes |
| Reserved leaves | 4080..4095 of a main tree sign only management actions |
| Tweakable hash | `H(pubSeed, adrs, data) = keccak256(pubSeed \|\| adrs \|\| data)`, adrs as in the Quantum Kit's `docs/SCHEME.md` |
| Key derivation | the Quantum Kit's labels (`everleaf/leafvault/v1/...`), from a 32-byte seed |

### Why w = 16 still fits Solana

The question was whether verifying a w = 16 signature fits Solana's compute and transaction limits.

**Compute.** A verifier finishes every chain: `sum(15 - digit_i)` keccak calls of 96 bytes, then one 2,208-byte leaf
compression and 12 node hashes. The `sol_keccak256` syscall costs 85 CU plus 1 CU per 2 bytes, so a 96-byte chain step
costs 133 CU in the syscall and about 160 CU with the loop around it (spike measurement). The checksum bounds the work:

| digest | chain steps | WithdrawSol cost (measured) |
|---|---|---|
| average of 24 random digests | 525 | 94,751 CU |
| best of 200,000 searched digests | 690 | 120,492 CU |
| worst case (all message digits 0) | 990 | 167,294 CU (fit: 12,847 + 156 per step, within 13 CU on every sample) |

The worst case is under 12% of the 1,400,000 CU transaction maximum and under the 200,000 CU default instruction
budget, so one instruction verifies a whole signature. No split verification across transactions is needed for
compute. Clients still request 250,000 CU to leave room for the token CPI.

**Transaction size.** A signature plus its path is 2,528 bytes. That does not fit the classic 1,232-byte packet, but
fits the 4,096-byte transaction size (SIMD-0296) with room for the accounts and the action: an inline WithdrawSol
transaction is 2,808 bytes as v1 (measured on a local validator, `runs/`). Where large transactions are
not available on a cluster, a relayer uploads the 2,528 bytes first, in three `StageSig` transactions, into a buffer
account only it can write, and the action then reads the signature from the buffer (section 6). So the program supports
both: **inline** (one transaction) and **staged** (three or four small transactions plus the action).

**v1 transactions.** The 4,096-byte size applies only to transactions in the v1 format (SIMD-0385, version byte
129); legacy and v0 transactions stay at 1,232 bytes. The client builds v1 itself (`client/src/wire.ts`), since
@solana/web3.js 1.x does not know the format, and requests compute units and the loaded-accounts limit through the v1
config fields (v1 ignores ComputeBudget instructions and reads an unset limit as 0). Status read with the Agave 4.4.2
CLI on 2026-12-07 (`solana feature status`, feature `txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL`, "SIMD-0385:
Transaction V1"): active on mainnet since epoch 1035 and on devnet since epoch 1140. On a local Agave 4.4.2 test
validator an inline WithdrawSol landed as one 2,808-byte v1 transaction using 99,430 CU (`runs/`). Earlier, the Agave
4.0.3 test validator refused the large legacy transaction (`VersionedTransaction too large: 3784 bytes (max:
encoded/raw 1644/1232)`), which is why the staged path exists. A staged WithdrawSol action costs 103,649 CU including
the compute-budget instruction (Agave 4.0.3 local validator).

**Alternatives considered.**

- *w = 256* (Solana Winternitz vault, see section 12): 34 chains, signature 1,088 bytes, but up to 255 steps per chain:
  a worst case of about 8,700 keccak calls, about 1.4M CU, which does not fit one transaction and needs a target-sum
  encoding to cap. It would also fork the scheme from the EVM vault.
- *w = 4*: 133 chains, 4,256-byte signature, does not fit even a 4 KB transaction.
- *Truncated 224-bit hashes*: saves bytes but lowers the security margin and forks the scheme.

w = 16 with n = 32 is the balanced point for both chains, which is why the EVM vault uses it too.

## 3. Accounts

### Vault (state + SOL)

One program-owned PDA per vault holds the state **and** the vault's SOL (lamports above its rent-exempt minimum).

```text
vault_id = keccak256("everleaf/leaf-vault-solana/v1/vault" || cluster || first_root || pub_seed)
vault    = PDA(program_id, ["vault", vault_id])
```

- `first_root` is in the address, as on the EVM factory (CREATE2 over firstRoot and salt), so nobody can front-run the
  creation of an address with a different root: the address can only ever be created with the owner's tree.
- `pub_seed` is the Quantum Kit's public seed of the vault's secret. Every tree of the vault hashes under it, the
  guardian tree included (a guardian has its own secret but the vault's public seed, as on EVM).
- `cluster` is a 32-byte cluster tag, by convention the cluster's genesis hash. The program cannot read the genesis hash
  (there is no sysvar for it), so the tag is *declared* by the creator. It still separates clusters: a vault created for
  devnet has a different address, and so different digests, from a vault with the same tree for mainnet.
- The address is known before the vault exists, so it can receive SOL and have token accounts (ATAs of an off-curve
  owner) before `Create` runs. `Create` copes with a pre-funded address.

State (fixed 240 bytes, little-endian):

| field | type | meaning |
|---|---|---|
| discriminator | `[u8; 8]` | `"LEAFVLT1"` |
| version | u8 | 1 |
| bump | u8 | PDA bump |
| _pad | `[u8; 6]` | zero |
| vault_id | `[u8; 32]` | PDA seed |
| cluster | `[u8; 32]` | declared cluster tag |
| pub_seed | `[u8; 32]` | WOTS+ public seed, fixed for life |
| root | `[u8; 32]` | main tree root |
| guardian_root | `[u8; 32]` | guardian tree root, zero = no guardian |
| pending_root | `[u8; 32]` | root proposed by the guardian, zero = none |
| recovery_ready_at | i64 | unix time the pending root may be installed |
| epoch | u32 | main tree number, +1 on every new root |
| next_leaf | u32 | lowest unused normal leaf (0..4080) |
| next_reserved | u32 | lowest unused reserved leaf (4080..4096) |
| guardian_epoch | u32 | guardian tree number, +1 on every SetGuardian |
| next_guardian_leaf | u32 | lowest unused guardian leaf |
| _pad | `[u8; 4]` | zero |

### Token accounts

Ordinary SPL Token or Token-2022 accounts whose **owner (authority) is the vault PDA**, usually the vault's associated
token accounts. The program signs transfers out of them with the vault's seeds (`invoke_signed`). Token-2022 mints with
transfer hooks are not supported (the hook's extra accounts are not passed).

### Signature buffer (staged mode only)

```text
buffer = PDA(program_id, ["sig", vault, relayer])
```

2,536 bytes: an 8-byte discriminator and the 2,528-byte signature + path. Only `relayer` (a transaction signer) can
write its buffer. The action that consumes the buffer closes it and returns the rent to the relayer.

## 4. What is signed

Every digest is domain-separated for Solana and binds the cluster tag, the program, the vault, the tree, the leaf, an
expiry, the relayer fee and the exact action:

```text
DOMAIN = keccak256("everleaf/leaf-vault-solana/v1")
digest = keccak256(
    DOMAIN          32
    action          u8      1 WithdrawSol, 2 TransferToken, 3 Regrow, 4 SetGuardian, 5 CancelRecovery, 6 ProposeRecovery
    cluster         32
    program_id      32
    vault           32      the vault PDA
    kind            u8      0 main tree, 1 guardian tree
    epoch           u32     main epoch, or guardian epoch for ProposeRecovery
    leaf            u32
    expires_at      i64     unix seconds; the action fails after it
    relay_fee       u64     lamports the vault pays the submitting relayer
    payload                 per action, below
)
```

| action | payload |
|---|---|
| WithdrawSol | recipient (32), lamports (u64) |
| TransferToken | token_program (32), mint (32), destination token account (32), amount (u64), decimals (u8) |
| Regrow | new_root (32) |
| SetGuardian | guardian_root (32) (zero removes the guardian) |
| CancelRecovery | nothing |
| ProposeRecovery | new_root (32) |

All integers are little-endian. EVM digests use a different domain tag and `abi.encode`, so a signature can never be
valid on both chains (and the keys should differ anyway, section 7).

## 5. Instructions

| # | instruction | signed by | accounts |
|---|---|---|---|
| 0 | Create `{cluster, first_root, pub_seed}` | nobody (payer pays rent) | vault (w), payer (s, w), system program |
| 1 | WithdrawSol | main leaf 0..4079 | vault (w), relayer (s, w), buffer or program id, recipient (w) |
| 2 | TransferToken | main leaf 0..4079 | vault (w), relayer (s, w), buffer or program id, token program, source (w), mint, destination (w) |
| 3 | Regrow `{new_root}` | any main leaf | vault (w), relayer (s, w), buffer or program id |
| 4 | SetGuardian `{guardian_root}` | any main leaf | same |
| 5 | CancelRecovery | any main leaf | same |
| 6 | ProposeRecovery `{new_root}` | guardian leaf | same |
| 7 | ExecuteRecovery | nobody, after the delay | vault (w) |
| 8 | StageSig `{offset, bytes}` | relayer | buffer (w), relayer (s, w), vault, system program |
| 9 | CloseBuffer | relayer | buffer (w), relayer (s, w), vault |

Signed instructions (1..6) carry: `leaf u32, expires_at i64, relay_fee u64, mode u8` then, if `mode = 0` (inline), the
2,144-byte signature and 384-byte path, then the payload. With `mode = 1` the signature and path come from the buffer.

### Rules, as on the EVM vault

- **One use per leaf, strictly increasing.** A main leaf `i` is accepted only if `i >= next` for its region (normal or
  reserved), and then `next = i + 1`. Skipping forward is allowed, going back never is. Guardian leaves have their own
  counter. The counter is written before any transfer, so a replay of the same signature fails with `LeafUsed`.
- **Reserved leaves** (4080..4095) may sign only Regrow, SetGuardian and CancelRecovery, so a vault whose normal leaves
  are spent (or whose signing device is lost mid-tree) can still regrow.
- **Regrow** installs a new main root: epoch + 1, both counters reset, any pending recovery is cancelled.
- **Guardian** (optional): a second tree, set with SetGuardian (guardian epoch + 1, counter reset, pending cancelled).
  A guardian leaf can ProposeRecovery of a new main root. Anyone can ExecuteRecovery after **7 days** unless the main tree
  cancels first (CancelRecovery, SetGuardian or Regrow). A new proposal replaces the old one and restarts the delay.
- **Relayers.** Anyone may submit a signed action; the Ed25519 signer of the transaction only pays fees. The vault pays
  the relayer exactly the signed `relay_fee` in lamports (0 = nothing). A front-runner can only submit the same signed
  action and earn the same fee.
- **Expiry.** `expires_at` is checked against the Clock sysvar.
- **Rent.** The vault never drops below its rent-exempt minimum; WithdrawSol and fees fail with `InsufficientFunds`
  rather than closing it.

## 6. Staged mode

`StageSig {offset u16, bytes}` writes a chunk of the 2,528-byte signature + path into the relayer's buffer, creating it
(relayer pays rent) on first use. Chunks of up to 900 bytes fit a 1,232-byte transaction, so three transactions stage a
signature. The action then runs with `mode = 1` and reads the buffer; a wrong or half-written buffer is just a bad
signature. The action closes the buffer. `CloseBuffer` returns the rent of an abandoned buffer.

Staging reveals the signature on-chain before it is used. That is harmless: the signature authorises only the one action
it signs, and anyone who copies it can only submit that action.

## 7. Keys and cross-chain separation

The program cannot stop a user from using one secret for two vaults, but two vaults with one secret share one-time keys:
signing leaf 5 for each reveals two signatures of one key, enough to forge. The client therefore never uses a master
secret directly. It derives a per-cluster, per-program seed:

```text
solana_seed = keccak256(master || "everleaf/leaf-vault-solana/v1/seed" || cluster || program_id)
```

and passes `solana_seed` to the Quantum Kit as the vault's seed. A master secret used for an EVM vault and for a Solana
vault therefore yields unrelated trees.

The client must also persist "leaf i is used" **before** releasing a signature (the Quantum Kit's ledger does this).

## 8. Native program, not Anchor

Anchor 1.0 is installed, and we wrote the first version native on `solana-program` 4.0 because:

- the 2,528-byte signature must be read in place from instruction data or the buffer. Anchor's argument deserialisation
  copies arguments onto the 4 KB stack frame, which a 2.5 KB array nearly fills;
- the verifier is a tight loop over a syscall, where the framework adds nothing;
- fewer dependencies to pin and audit.

Accounts are checked by hand: owner, PDA derivation, signer, writable and the token program id.

## 9. Measured compute

From `programs/leaf-vault/tests/compute.rs` and `tests/transfer_token.rs` (release SBF build, litesvm; run with
`--nocapture`):

| case | CU |
|---|---|
| verification, per chain step | 156 |
| fixed cost of a WithdrawSol (parsing, leaf compression, 12 nodes, PDA check, state) | about 12,850 |
| WithdrawSol, average digest (525 steps) | about 94,750 |
| WithdrawSol, worst-case digest (990 steps) | about 167,300 (extrapolated from the exact linear fit) |
| TransferToken, one sample each for Token and Token-2022 | 95,351 and 94,695 |

## 10. Trust and limits

- **Quantum framing.** WOTS+ and Merkle trees rely only on hash preimage and second-preimage resistance, which Grover's
  algorithm weakens to about 128 bits for a 256-bit hash. No Ed25519 key authorises a spend. That is the only quantum
  claim made: the rest of Solana (validators, the relayer's fee payer, the upgrade authority) still uses Ed25519.
- **Upgrade authority.** On devnet the program is upgradable, so its upgrade authority could replace the code. A mainnet
  deployment should be made immutable (or the authority held by a hash-based scheme) after an audit.
- **One-time keys.** Reusing a leaf for two different digests leaks enough to forge. The program refuses a used leaf, but
  a signature that was produced and never submitted is still a risk if the same leaf is later signed again: clients must
  record leaves as used before releasing signatures.
- **Liveness.** A relayer can refuse to submit; the owner can submit itself from any fee payer.

## 11. Testing

- Rust unit tests: digits, hashing, verification against the Quantum Kit's published vectors, state layout, digests,
  instruction parsing.
- Program tests (litesvm, the built `.so`): every instruction's happy path, replay, wrong leaf, tampered signature, wrong
  vault, expired, reserved-leaf limits, recovery delay, staged mode, and compute.
- Cross-check: the TypeScript client signs with the Quantum Kit and writes `tests/vectors/client-actions.json`; the
  program tests replay those signatures against the program.
- Property tests (`crates/leaf-wots/tests/properties.rs`) and cargo-fuzz targets (`fuzz/`): the checksum property,
  tampered signatures, random proofs, and the instruction decoder on any bytes. Fuzzing hours are recorded in `runs/`.
- v1 wire format: `client/test/wire.test.ts` reads the client's v1 bytes back with an independent parser written from
  the SIMD-0385 text and checks the Ed25519 signatures over the signed bytes; the local-validator run in `runs/` shows
  a validator accepting them.

## 12. Prior art and credits

- **Solana Winternitz vault** (Dean Little, 2025, now under blueshift-gg on GitHub, MIT): a vault PDA derived from the Merkle root of a
  Winternitz public key, using the keccak syscall; each spend closes the vault and splits the rest into a fresh vault,
  because the key is one-time. We took from it the idea of deriving the vault PDA from the key commitment and the use of
  the keccak syscall for chain hashing. We differ by keeping a 4,096-key tree per vault (the address survives many
  spends), full 256-bit hashes with a checksum, guardian recovery, and SPL token support. Its first scheme (224-bit, no
  checksum) was later replaced by its authors; this design does not share that weakness (section 13).
- **SPHINCS+/XMSS** for the tweakable hash and address-word style, via the EVM Leaf Vault.

## 13. Note: the missing-checksum flaw of solana-winternitz 0.1.x does not apply here (checked 2026-12-07)

**The flaw.** `solana-winternitz` 0.1.0 and 0.1.1 (crates.io, published 2025-01-03) sign a keccak256 digest by
walking one hash chain per digest byte (32 chains, 224-bit chain values, 256 steps each): chain `i` is revealed at step
`256 - d_i`, and the verifier hashes it `d_i` more times (`src/privkey.rs`, `src/signature.rs` of 0.1.1). There are no
checksum chains. Anyone holding a signature for digest `d` can hash chain `i` forward, which lowers the revealed
position, and so produce a valid signature for any digest `d'` with `d'_i <= d_i` on every chain. With 32 independent
bytes, such a `d'` is found by grinding messages. The 0.3.0 README (published 2026-11-14) states that 0.2 and later are
a new scheme (target-sum encoding, DKKW25) and that the 0.1.x scheme "must not be used". Sources: the crate sources of
0.1.1 and 0.3.0 downloaded from crates.io on 2026-12-07; github.com/blueshift-gg/solana-winternitz.

**Why it does not apply to this vault.**

1. *Checksum chains.* Our digest gives 64 base-16 message digits `m_i`; three more digits encode the checksum
   `C = sum(15 - m_i)` (`leaf_wots::digits`). If a forger raises any message digit (hashes a chain forward), `C` falls,
   so some checksum digit must go *down*, which needs a preimage of keccak256. No digest `d' != d` has every one of
   its 67 digits at or above those of `d`. The `checksum_domination` fuzz target and the `digits` property tests
   check exactly this.
2. *Direction.* Our verifier walks chain `i` from digit `a_i` to 15 (`verify_steps` = `sum(15 - a_i)`), the WOTS+
   convention, and the checksum is over `15 - m_i`, which is the quantity a forger can only decrease.
3. *Hash length.* Chain values are 32 bytes, not 28; every hash is tweaked with the public seed and a per-chain,
   per-step address word, so chain values of different positions, leaves, trees and vaults are never interchangeable.
4. *Tests.* Beyond the domination property: tampering any proof byte, the digest, leaf, kind, epoch or public seed of
   a valid signature fails (`verify_mutation` fuzz target and unit tests), and the verifier never panics on any input
   (`verify_no_panic`).

What this note does not say: that the scheme as a whole is proven secure, or that the program is free of other bugs. It
is not audited (see `docs/audit/`).
