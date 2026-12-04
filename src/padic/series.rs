use crate::padic::u256::U256;
use std::sync::LazyLock;

pub const EULER_SERIES_LEN: usize = 258;
pub const STAGE_LIMITS: [usize; 8] = [4, 6, 10, 18, 35, 68, 133, 258];

pub static FACTS_256: LazyLock<[U256; EULER_SERIES_LEN]> = LazyLock::new(|| {
    let mut table = [U256::ZERO; EULER_SERIES_LEN];
    table[0] = U256::ONE;
    table[1] = U256::ONE;
    let mut f = U256::ONE;
    for n in 2..EULER_SERIES_LEN {
        f = f.wrapping_mul(U256::from_u64(n as u64));
        table[n] = f;
    }
    table
});

/// Constant-time Mahler 2-adic scale-jump transcendental evaluation.
/// Because `z_even` is in `2*Z_2`, `z^(2^8) = z^256 ≡ 0 (mod 2^256)` identically,
/// so a fixed 8-iteration loop executes in constant time with zero secret-dependent branches.
#[inline]
pub fn mahler_scale_unit(z_even: U256, twist_odd: U256) -> U256 {
    let masked_even = U256([z_even.0[0] & !1u64, z_even.0[1], z_even.0[2], z_even.0[3]]);
    let is_z = masked_even.ct_is_zero();
    let mut zk = U256::ct_select(U256::from_u64(6), masked_even, is_z);

    let tw_base = U256([twist_odd.0[0] | 1u64, twist_odd.0[1], twist_odd.0[2], twist_odd.0[3]]);
    let mut tw = tw_base;
    let mut acc = U256::ONE;

    for k in 0..8usize {
        let term = tw.wrapping_mul(zk);
        if (k & 1) == 0 {
            acc = acc.wrapping_add(term);
        } else {
            acc = acc.wrapping_sub(term);
        }
        zk = zk.wrapping_mul(zk);
        tw = tw.wrapping_mul(tw_base);
    }
    U256([acc.0[0] | 1u64, acc.0[1], acc.0[2], acc.0[3]])
}

/// Constant-time Horner evaluation of the Euler–Eisenstein 2-adic transcendental bijection.
#[inline]
pub fn eval_euler_transcendental(a_coeffs: &[U256; EULER_SERIES_LEN], x: U256) -> U256 {
    let mut acc = U256::ZERO;
    for n in (0..EULER_SERIES_LEN).rev() {
        acc = acc.wrapping_mul(x).wrapping_add(a_coeffs[n]);
    }
    acc
}

/// Strictly branchless constant-time Newton Series Reversion over `Z_2 / 2^256 Z_2`.
/// Loop bounds `STAGE_LIMITS` are public compile-time constants; `diff == 0` naturally adds `0`.
#[inline]
pub fn invert_euler_transcendental(a_coeffs: &[U256; EULER_SERIES_LEN], y: U256) -> U256 {
    let mut x = U256::from_u64((y.0[0] ^ a_coeffs[0].0[0]) & 1);

    for (idx, &limit) in STAGE_LIMITS.iter().enumerate() {
        let p_bits = 1usize << (idx + 1);
        let mut fx = a_coeffs[limit - 1];
        let mut dfx = U256::ZERO;
        for n in (0..(limit - 1)).rev() {
            dfx = dfx.wrapping_mul(x).wrapping_add(fx);
            fx = fx.wrapping_mul(x).wrapping_add(a_coeffs[n]);
        }
        fx = fx.mask_low(p_bits);
        dfx.0[0] |= 1;
        let diff = fx.wrapping_sub(y.mask_low(p_bits)).mask_low(p_bits);
        let inv_df = dfx.inv_odd();
        let delta = diff.wrapping_mul(inv_df);
        x = x.wrapping_sub(delta).mask_low(p_bits);
    }
    x
}
