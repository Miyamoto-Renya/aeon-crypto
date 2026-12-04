use crate::padic::{ct_eq_bytes, U256};
use crate::symmetric::AeonSponge;
use num_bigint::BigUint;
use num_traits::{One, Zero};
use serde::{Deserialize, Serialize};

/// Minimum accepted zoom slice width in bits for `verify_zoom` (prevents 0-bit / low-entropy bypass).
pub const MIN_ZOOM_WIDTH_BITS: usize = 128;

/// Maximum accepted total evaluation precision (`start_bit + width_bits`) in `verify_zoom` (prevents DoS).
pub const MAX_ZOOM_TOTAL_BITS: usize = 65_536;

/// Dynamic zoom-in integrity proof produced by `FulcrumOracle`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoomProof {
    pub start_bit: usize,
    pub width_bits: usize,
    pub challenge_nonce: [u8; 32],
    pub prf_tag: Vec<u8>,
    pub mahler_steps: usize,
}

/// FULCRUM-infinity: Zero-Collision Adaptive-Precision Integrity Oracle.
/// Uses full 256-bit Mahler transcendental entropy and PRF-authenticated slice responses
/// so repeated challenge nonces never expose linear differences of `tau`.
pub struct FulcrumOracle;

impl FulcrumOracle {
    /// Lazily generates the Mahler 2-adic transcendental `tau mod 2^target_bits` with full 256-bit entropy.
    /// `z_0` is a full 256-bit algebraic even integer in `2*Z_2 \ {0}` (`255` bits of seed entropy),
    /// and each scale step `k` multiplies by an independent odd integer coefficient `c_k in [1, 2^256)`.
    pub fn mahler_tau_at_precision(secret_seed: &[u8; 32], target_bits: usize) -> (BigUint, usize) {
        let prec = target_bits.max(8);
        let modulus = BigUint::one() << prec;
        let mask = &modulus - 1u32;

        let mut sp = AeonSponge::new(0x4655_4C43_5255_4D32);
        sp.absorb_bytes(secret_seed);

        // Full 255-bit entropy even seed z_0 = ((seed_word | 1) << 1) in [2, 2^256)
        let mut seed_z0 = sp.squeeze_u256();
        seed_z0.0[0] |= 1;
        let z0_big = (BigUint::from_bytes_le(&seed_z0.to_le_bytes()) << 1usize) & &mask;
        let mut zk = if z0_big.is_zero() {
            BigUint::from(6u32) & &mask
        } else {
            z0_big
        };

        let mut tau = BigUint::one();
        let mut k = 0usize;

        while !zk.is_zero() {
            let mut ck_u = sp.squeeze_u256();
            let sign_neg = ck_u.bit(255);
            ck_u.0[0] |= 1;
            let ck_big = BigUint::from_bytes_le(&ck_u.to_le_bytes());
            let term = (&ck_big * &zk) & &mask;

            if !sign_neg {
                tau = (&tau + &term) & &mask;
            } else {
                tau = (&tau + &modulus - &term) & &mask;
            }
            zk = (&zk * &zk) & &mask;
            k += 1;
        }
        (tau, k)
    }

    pub fn eval_integer_poly_raw_slice(
        coeffs: &[i64],
        secret_seed: &[u8; 32],
        start_bit: usize,
        width_bits: usize,
    ) -> (Vec<u8>, usize) {
        let total_bits = start_bit + width_bits.max(1);
        let (tau, steps) = Self::mahler_tau_at_precision(secret_seed, total_bits);
        let modulus = BigUint::one() << total_bits;
        let mask = &modulus - 1u32;

        let mut acc = BigUint::zero();
        for &c in coeffs.iter().rev() {
            acc = (&acc * &tau) & &mask;
            if c >= 0 {
                acc = (&acc + BigUint::from(c as u64)) & &mask;
            } else {
                let neg_mag = BigUint::from((-c) as u64) & &mask;
                acc = (&acc + &modulus - neg_mag) & &mask;
            }
        }

        let slice_mask = (BigUint::one() << width_bits) - 1u32;
        let slice_val = (acc >> start_bit) & slice_mask;
        let out_bytes_len = width_bits.div_ceil(8);
        let mut raw = slice_val.to_bytes_le();
        raw.resize(out_bytes_len, 0);
        (raw, steps)
    }

    pub fn eval_data_raw_slice(
        secret_seed: &[u8; 32],
        data: &[u8],
        start_bit: usize,
        width_bits: usize,
    ) -> (Vec<u8>, usize) {
        let total_bits = start_bit + width_bits.max(1);
        let (tau, steps) = Self::mahler_tau_at_precision(secret_seed, total_bits);
        let modulus = BigUint::one() << total_bits;
        let mask = &modulus - 1u32;

        let mut acc = BigUint::from((data.len() as u64) + 1) & &mask;
        for chunk in data.chunks(8).rev() {
            let mut buf = [0u8; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            let coeff = u64::from_le_bytes(buf);
            acc = ((&acc * &tau) + coeff) & &mask;
        }

        let slice_mask = (BigUint::one() << width_bits) - 1u32;
        let slice_val = (acc >> start_bit) & slice_mask;
        let out_bytes_len = width_bits.div_ceil(8);
        let mut raw = slice_val.to_bytes_le();
        raw.resize(out_bytes_len, 0);
        (raw, steps)
    }

    /// Produces a Sponge-PRF authenticated zoom tag binding `(secret_seed, challenge_nonce, coordinates, raw_slice)`.
    /// Even if `challenge_nonce` is reused across distinct messages, no XOR cancellation occurs.
    pub fn prove_zoom(
        secret_seed: &[u8; 32],
        data: &[u8],
        start_bit: usize,
        width_bits: usize,
        challenge_nonce: [u8; 32],
    ) -> ZoomProof {
        let (raw_slice, mahler_steps) =
            Self::eval_data_raw_slice(secret_seed, data, start_bit, width_bits);

        let mut prf = AeonSponge::new(0x5A4F_4F4D_5052_4632);
        prf.absorb_bytes(secret_seed);
        prf.absorb_bytes(&challenge_nonce);
        prf.absorb_u256(U256::from_u128(
            ((start_bit as u128) << 64) | (width_bits as u128),
        ));
        prf.absorb_bytes(&raw_slice);

        let tag_len = raw_slice.len().max(32);
        let mut prf_tag = vec![0u8; tag_len];
        prf.squeeze_bytes(&mut prf_tag);

        ZoomProof {
            start_bit,
            width_bits,
            challenge_nonce,
            prf_tag,
            mahler_steps,
        }
    }

    pub fn verify_zoom(secret_seed: &[u8; 32], data: &[u8], proof: &ZoomProof) -> bool {
        if proof.width_bits < MIN_ZOOM_WIDTH_BITS {
            return false;
        }
        let Some(total_bits) = proof.start_bit.checked_add(proof.width_bits) else {
            return false;
        };
        if total_bits > MAX_ZOOM_TOTAL_BITS {
            return false;
        }
        let expected = Self::prove_zoom(
            secret_seed,
            data,
            proof.start_bit,
            proof.width_bits,
            proof.challenge_nonce,
        );
        ct_eq_bytes(&expected.prf_tag, &proof.prf_tag)
    }
}
