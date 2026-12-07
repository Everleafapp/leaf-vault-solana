# Invariants

Each line: the property, where it is enforced, and the test that checks it. "P" is `programs/leaf-vault/src/`,
"W" is `crates/leaf-wots/src/`, "T" is `programs/leaf-vault/tests/`.

## Authorisation

1. **No value moves without a valid signature.** Every handler that moves SOL or tokens or changes a root runs
   `verify` first and returns `BadSignature` otherwise (P `processor.rs`, `signed_action`). Tests: T `withdraw_sol.rs`,
   `transfer_token.rs` (tampered signature, wrong vault).
2. **A signature binds everything it authorises**: cluster, program id, vault, tree kind and epoch, leaf, expiry,
   relay fee and every action field (P `digest.rs`). A change to any of them changes the digest. Tests: P `digest.rs`
   unit tests, T `client_vectors.rs`.
3. **The verifier never accepts a changed input.** Tampering any proof byte, the digest, leaf, kind, epoch or public
   seed fails. Tests: W `tests/properties.rs`, fuzz `verify_mutation`.
4. **The checksum makes digests incomparable** (no digest's digits all sit at or above another's), so a signature
   cannot be pushed forward into a signature for another digest. Tests: W `tests/properties.rs`, fuzz
   `checksum_domination`. See `docs/DESIGN.md` section 13.
5. **Leaf index out of range is refused** (`leaf >= 4096` in both `verify` and the handler).

## One-time use

6. **Each region's counter only goes up.** A main leaf `i` is accepted only if `i >= next_leaf` (normal) or
   `i >= next_reserved` (reserved), a guardian leaf only if `i >= next_guardian_leaf`; afterwards the counter is
   `i + 1`. Test: T `withdraw_sol.rs` (replay fails with `LeafUsed`), `guardian.rs`.
7. **The leaf is spent before any transfer or CPI**, and state is written before the token CPI.
8. **Reserved leaves (4080..4095) sign only Regrow, SetGuardian, CancelRecovery.** Test: T `withdraw_sol.rs`,
   `transfer_token.rs`.
9. **A new tree resets its counters**: Regrow bumps the main epoch, SetGuardian the guardian epoch, and both clear any
   pending recovery. Old signatures fail because the epoch is in the digest and in every hash address.

## Funds

10. **The vault never drops below rent exemption** (`move_lamports` floor); WithdrawSol and relay fees fail with
    `InsufficientFunds` instead. Test: T `withdraw_sol.rs`.
11. **The relayer gets exactly the signed `relay_fee`**, nothing more. Test: T `guardian.rs`, `withdraw_sol.rs`.
12. **Tokens move only by `TransferChecked`** through SPL Token or Token-2022 (program id checked), signed with the
    vault PDA's seeds. Test: T `transfer_token.rs`.
13. **WithdrawSol refuses the vault as recipient.**

## Accounts

14. **The vault is the PDA of its own id** (`["vault", vault_id]`), owned by the program, with the stored bump
    (`load_vault`). Its id commits to the cluster tag, first root and public seed, so nobody can create it with another
    tree. Test: T `create.rs`, `accounts.rs`.
15. **A signature buffer belongs to one relayer and one vault** (PDA check in `check_buffer`) and is closed by the
    action that consumes it. Test: T `staged.rs`.

## Recovery

16. **A guardian proposal waits 7 days**; anyone may execute after, the main tree may cancel before. A new proposal
    restarts the delay. Test: T `recovery.rs`.

## Robustness

17. **No input panics the decoder or the verifier.** Fuzz: `instruction_unpack`, `verify_no_panic`.
