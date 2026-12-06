//! Compute units of verification, measured on the built program. Run with `--nocapture` to print the table that
//! docs/DESIGN.md quotes.
mod common;

use common::*;
use leaf_vault::digest::{Action, Signed};
use leaf_vault::instruction::Args;
use leaf_vault::wots::verify_steps;
use solana_address::Address;
use solana_instruction::AccountMeta;
use solana_signer::Signer;

const SOL: u64 = 1_000_000_000;

/// Send a WithdrawSol for `leaf` with expiry `expires_at`; return (chain steps, compute units).
fn measure(env: &mut Env, owner: &Owner, v: &Address, leaf: u32, expires_at: i64) -> (u32, u64) {
    let to = Address::new_unique();
    let signed = Signed { leaf, expires_at, relay_fee: 0 };
    let action = Action::WithdrawSol { recipient: to.to_bytes(), lamports: SOL / 100 };
    let d = env.digest_for(v, &signed, &action);
    let proof = owner.main(0).prove(leaf, &d);
    let ix = env.signed_ix(
        v,
        &env.payer.pubkey(),
        &signed,
        Some(&proof),
        &Args::WithdrawSol { lamports: SOL / 100 },
        vec![AccountMeta::new(to, false)],
    );
    let meta = env.send(&[ix]).unwrap();
    (verify_steps(&d), meta.compute_units_consumed)
}

#[test]
fn verification_cost_is_linear_in_chain_steps_and_fits_a_transaction() {
    let mut env = Env::new();
    let owner = Owner::new(90);
    let v = env.create_vault(&owner, 10 * SOL);
    let mut pts = Vec::new();
    for leaf in 0..24 {
        pts.push(measure(&mut env, &owner, &v, leaf, LATER));
    }
    // A digest with many steps: search expiries (the digest is a hash, so this is the only way to steer it).
    let to = Address::new_unique();
    let mut best = (0u32, LATER);
    for e in 0..200_000i64 {
        let signed = Signed { leaf: 24, expires_at: LATER - e, relay_fee: 0 };
        let action = Action::WithdrawSol { recipient: to.to_bytes(), lamports: SOL / 100 };
        let s = verify_steps(&env.digest_for(&v, &signed, &action));
        if s > best.0 {
            best = (s, LATER - e);
        }
    }
    // Send the searched digest (same recipient as in the search).
    let signed = Signed { leaf: 24, expires_at: best.1, relay_fee: 0 };
    let action = Action::WithdrawSol { recipient: to.to_bytes(), lamports: SOL / 100 };
    let d = env.digest_for(&v, &signed, &action);
    let proof = owner.main(0).prove(24, &d);
    let ix = env.signed_ix(
        &v,
        &env.payer.pubkey(),
        &signed,
        Some(&proof),
        &Args::WithdrawSol { lamports: SOL / 100 },
        vec![AccountMeta::new(to, false)],
    );
    let high = (verify_steps(&d), env.send(&[ix]).unwrap().compute_units_consumed);
    pts.push(high);

    // Least-squares fit cu = a + b * steps.
    let n = pts.len() as f64;
    let (sx, sy) = pts.iter().fold((0.0, 0.0), |(x, y), p| (x + p.0 as f64, y + p.1 as f64));
    let (mx, my) = (sx / n, sy / n);
    let b = pts.iter().map(|p| (p.0 as f64 - mx) * (p.1 as f64 - my)).sum::<f64>()
        / pts.iter().map(|p| (p.0 as f64 - mx).powi(2)).sum::<f64>();
    let a = my - b * mx;
    let worst = a + b * 990.0;
    let avg_steps = pts[..24].iter().map(|p| p.0 as f64).sum::<f64>() / 24.0;
    let avg_cu = pts[..24].iter().map(|p| p.1 as f64).sum::<f64>() / 24.0;
    let max_err = pts.iter().map(|p| (p.1 as f64 - (a + b * p.0 as f64)).abs()).fold(0.0, f64::max);
    println!("WithdrawSol compute units (inline proof):");
    println!("  fit: {a:.0} + {b:.1} per chain step (max deviation {max_err:.0} CU over {} samples)", pts.len());
    println!("  average of 24 random digests: {avg_steps:.0} steps, {avg_cu:.0} CU");
    println!("  searched digest: {} steps, {} CU", high.0, high.1);
    println!("  worst case (990 steps, all-zero digest), extrapolated: {worst:.0} CU");
    assert!(max_err < 2_000.0, "cost is not linear in steps");
    assert!(worst < 300_000.0, "worst case {worst} CU");
}
