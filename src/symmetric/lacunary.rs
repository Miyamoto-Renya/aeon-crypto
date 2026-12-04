use crate::error::{CryptoError, Result};
use crate::padic::{ct_eq_u64, U256};
use crate::symmetric::aeon256::{Aeon256, AeonSponge};
use core::hint::black_box;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const LACUNARY_BLOCK_PLAIN_BYTES: usize = 14;
pub const LACUNARY_BLOCK_CIPHER_BYTES: usize = 32;
pub const LACUNARY_SIV_BYTES: usize = 32;
const LACUNARY_HORIZON_BITS: usize = 136;

/// Constant-time 192-bit unsigned division by `d > 0`: returns `(quotient, remainder)`.
#[inline]
fn ct_div_rem_u192_by_u64(num: [u64; 3], d: u64) -> ([u64; 3], u64) {
    let mut quot = [0u64; 3];
    let mut rem = 0u128;
    let d128 = d as u128;

    for bit in (0..192).rev() {
        let limb_idx = bit / 64;
        let bit_idx = bit % 64;
        let in_bit = ((black_box(num[limb_idx]) >> bit_idx) & 1) as u128;
        rem = (rem << 1) | in_bit;

        let diff = rem.wrapping_sub(d128);
        let lt = (diff >> 127) & 1; // 1 if rem < d, 0 if rem >= d
        let ge = lt ^ 1;
        let mask = 0u128.wrapping_sub(ge);

        rem ^= mask & (rem ^ diff);
        quot[limb_idx] |= (ge as u64) << bit_idx;
    }
    (quot, rem as u64)
}

/// AEON-Lacunary Seal: Hashless Self-Authenticating AEAD over `Z_2` with Sponge-KDF nonce isolation
/// and constant-time fixed-width Babylonian extraction (zero `BigInt`, zero early block exits).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct LacunarySeal {
    master_key: U256,
    base_nonce: U256,
}

impl LacunarySeal {
    pub fn new(key: &[u8; 32], nonce: &[u8; 32]) -> Self {
        Self {
            master_key: U256::from_le_bytes(key),
            base_nonce: U256::from_le_bytes(nonce),
        }
    }

    /// Computes a Synthetic IV (SIV) over the fixed-width padded plaintext stream (`num_blocks * 14` bytes),
    /// binding `(master_key, base_nonce, aad_digest, padded_stream)`.
    /// Hashing the fixed-width padded stream ensures constant-time verification length in `open()`
    /// regardless of whether a forged ciphertext decrypts to an out-of-bounds length header.
    fn derive_siv(&self, aad_digest: U256, padded_stream: &[u8]) -> U256 {
        let mut siv_sp = AeonSponge::new(0x4C41_435F_5349_5632);
        siv_sp.absorb_u256(self.master_key);
        siv_sp.absorb_u256(self.base_nonce);
        siv_sp.absorb_u256(aad_digest);
        siv_sp.absorb_u256(U256::from_u64(padded_stream.len() as u64));
        siv_sp.absorb_bytes(padded_stream);
        siv_sp.squeeze_u256()
    }

    /// Derives strictly domain-separated per-block cipher, radix `tau_k`, and `tau_lac` via `AeonSponge`,
    /// bound to the full-message `siv` so no block context can ever be replayed or spliced across messages.
    fn derive_block_context(
        &self,
        aad_digest: U256,
        siv: U256,
        block_index: u64,
        num_blocks: u64,
        is_final: bool,
    ) -> (Aeon256, u64, U256, i64) {
        let mut kdf = AeonSponge::new(0x4C41_435F_424C_4B32);
        kdf.absorb_u256(self.master_key);
        kdf.absorb_u256(self.base_nonce);
        kdf.absorb_u256(aad_digest);
        kdf.absorb_u256(siv);
        kdf.absorb_u256(U256([
            block_index,
            num_blocks,
            if is_final { 1 } else { 0 },
            0x4C41_4355_4E41_5259,
        ]));

        let blk_key = kdf.squeeze_u256();
        let blk_nonce = kdf.squeeze_u256();
        let seed_mat = kdf.squeeze_u256();
        let mut omega = kdf.squeeze_u256();
        omega.0[0] |= 1;

        let cipher = Aeon256::from_u256(blk_key, blk_nonce);
        let tau_k = (1u64 << 15) + ((seed_mat.0[0] & 0x1FFF) | 1); // in [32769, 40959]
        let tau_lac = U256::from_u64(tau_k).wrapping_add(omega.shl_bits(LACUNARY_HORIZON_BITS));
        let canary_m8 = if is_final { 3i64 } else { 1i64 };
        (cipher, tau_k, tau_lac, canary_m8)
    }

    #[inline]
    fn eval_poly_mod_256(coeffs: &[i64; 9], tau_lac: U256) -> U256 {
        let mut acc = U256::ZERO;
        for &c in coeffs.iter().rev() {
            let c_u256 = if c >= 0 {
                U256::from_u64(c as u64)
            } else {
                U256::from_u64((-c) as u64).wrapping_neg()
            };
            acc = acc.wrapping_mul(tau_lac).wrapping_add(c_u256);
        }
        acc
    }

    /// Computes positive offset `sum_{j=0..7} 8192 * tau_k^j mod 2^136` so valid evaluations
    /// become strictly non-negative unsigned integers `< 2^135`.
    #[inline]
    fn compute_positive_offset_136(tau_k: u64) -> U256 {
        let tk = U256::from_u64(tau_k);
        let c8192 = U256::from_u64(8192);
        let mut acc = U256::ZERO;
        for _ in 0..8 {
            acc = acc.wrapping_mul(tk).wrapping_add(c8192);
        }
        acc.mask_low(LACUNARY_HORIZON_BITS)
    }

    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let aad_digest = AeonSponge::hash_u256(0x4C41_435F_4141_4432, aad);
        let total_len = plaintext.len() as u64;
        let num_blocks_usize = (8 + plaintext.len()).div_ceil(LACUNARY_BLOCK_PLAIN_BYTES);
        let mut stream = vec![0u8; num_blocks_usize * LACUNARY_BLOCK_PLAIN_BYTES];
        stream[..8].copy_from_slice(&total_len.to_le_bytes());
        stream[8..8 + plaintext.len()].copy_from_slice(plaintext);

        let siv = self.derive_siv(aad_digest, &stream);
        let chunks: Vec<&[u8]> = stream.chunks_exact(LACUNARY_BLOCK_PLAIN_BYTES).collect();
        let num_blocks = chunks.len() as u64;
        let mut out = Vec::with_capacity(
            LACUNARY_SIV_BYTES + (num_blocks as usize) * LACUNARY_BLOCK_CIPHER_BYTES,
        );
        out.extend_from_slice(&siv.to_le_bytes());

        for (idx, chunk) in chunks.into_iter().enumerate() {
            let is_final = (idx as u64) + 1 == num_blocks;
            let (cipher, _tau_k, tau_lac, canary_m8) =
                self.derive_block_context(aad_digest, siv, idx as u64, num_blocks, is_final);

            let mut block_buf = [0u8; 16];
            block_buf[..chunk.len()].copy_from_slice(chunk);
            let mut val_112 = u128::from_le_bytes(block_buf);

            let mut coeffs = [0i64; 9];
            for coeff in coeffs.iter_mut().take(8) {
                *coeff = ((val_112 & 0x3FFF) as i64) - 8192;
                val_112 >>= 14;
            }
            coeffs[8] = canary_m8;

            let w = Self::eval_poly_mod_256(&coeffs, tau_lac);
            out.extend_from_slice(&cipher.encrypt_u256(w).to_le_bytes());
        }
        out
    }

    /// Constant-time multi-block SIV verification and decryption (no `BigInt`, no per-block early exits).
    pub fn open(&self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() < LACUNARY_SIV_BYTES + LACUNARY_BLOCK_CIPHER_BYTES
            || !ciphertext.len().is_multiple_of(LACUNARY_BLOCK_CIPHER_BYTES)
        {
            return Err(CryptoError::InvalidCiphertext);
        }
        let aad_digest = AeonSponge::hash_u256(0x4C41_435F_4141_4432, aad);
        let mut siv_arr = [0u8; 32];
        siv_arr.copy_from_slice(&ciphertext[..LACUNARY_SIV_BYTES]);
        let siv = U256::from_le_bytes(&siv_arr);
        let ct_body = &ciphertext[LACUNARY_SIV_BYTES..];
        let num_blocks = (ct_body.len() / LACUNARY_BLOCK_CIPHER_BYTES) as u64;

        let mut recovered_stream =
            Vec::with_capacity((num_blocks as usize) * LACUNARY_BLOCK_PLAIN_BYTES);
        // Accumulates 1 if ALL checks pass across ALL blocks, 0 if ANY check fails
        let mut all_ok_mask = 1u64;

        for (idx, ct_chunk) in ct_body.chunks_exact(LACUNARY_BLOCK_CIPHER_BYTES).enumerate() {
            let is_final = (idx as u64) + 1 == num_blocks;
            let (cipher, tau_k, tau_lac, expected_canary) =
                self.derive_block_context(aad_digest, siv, idx as u64, num_blocks, is_final);

            let mut ct_arr = [0u8; 32];
            ct_arr.copy_from_slice(ct_chunk);
            let w = cipher.decrypt_u256(U256::from_le_bytes(&ct_arr));

            // Add positive offset modulo 2^136 so valid M(tau_k) + Offset is strictly in [0, 2^135)
            let offset = Self::compute_positive_offset_136(tau_k);
            let v_shifted = w
                .mask_low(LACUNARY_HORIZON_BITS)
                .wrapping_add(offset)
                .mask_low(LACUNARY_HORIZON_BITS);

            let mut cur_u192 = [v_shifted.0[0], v_shifted.0[1], v_shifted.0[2]];
            let mut coeffs = [0i64; 9];

            for j in 0..9 {
                let (q, r) = ct_div_rem_u192_by_u64(cur_u192, tau_k);
                cur_u192 = q;
                if j < 8 {
                    // Valid u_j = m_j + 8192 must lie in [0, 16383] (i.e. r >> 14 == 0)
                    all_ok_mask &= ct_eq_u64(r >> 14, 0);
                    coeffs[j] = (r as i64) - 8192;
                } else {
                    all_ok_mask &= ct_eq_u64(r, expected_canary as u64);
                    coeffs[8] = r as i64;
                }
            }

            // Remaining quotient in Lacunary Sea must be strictly zero
            all_ok_mask &= ct_eq_u64(cur_u192[0] | cur_u192[1] | cur_u192[2], 0);

            // Reconstruct full 256-bit state to verify the upper 120-bit Transcendental Derivative Tail
            let mut acc = U256::ZERO;
            for j in (0..9).rev() {
                let cj = coeffs[j];
                let neg_flag = ((cj >> 63) & 1) as u64;
                let pos_u = U256::from_u64(cj.unsigned_abs());
                let c_u256 = U256::ct_select(pos_u.wrapping_neg(), pos_u, neg_flag);
                acc = acc.wrapping_mul(tau_lac).wrapping_add(c_u256);
            }
            all_ok_mask &= acc.ct_eq(&w);

            let mut val_112 = 0u128;
            for j in (0..8).rev() {
                let encoded = ((coeffs[j] + 8192) as u128) & 0x3FFF;
                val_112 = (val_112 << 14) | encoded;
            }
            let bytes_16 = val_112.to_le_bytes();
            recovered_stream.extend_from_slice(&bytes_16[..LACUNARY_BLOCK_PLAIN_BYTES]);
        }

        // Validate length header and trailing padding bytes without short-circuiting block loop
        let mut len_bytes = [0u8; 8];
        len_bytes.copy_from_slice(&recovered_stream[..8]);
        let raw_total_len = u64::from_le_bytes(len_bytes) as usize;
        let max_capacity = recovered_stream.len() - 8;

        let len_in_bounds = if raw_total_len <= max_capacity { 1u64 } else { 0u64 };
        all_ok_mask &= len_in_bounds;

        let safe_len = if len_in_bounds == 1 { raw_total_len } else { 0 };
        let expected_blocks = (8 + safe_len).div_ceil(LACUNARY_BLOCK_PLAIN_BYTES);
        all_ok_mask &= ct_eq_u64(expected_blocks as u64, num_blocks);

        let mut pad_or = 0u8;
        for (pos, &b) in recovered_stream[8..].iter().enumerate() {
            let is_pad = if pos >= safe_len { 0xFFu8 } else { 0x00u8 };
            pad_or |= black_box(b & is_pad);
        }
        all_ok_mask &= ct_eq_u64(pad_or as u64, 0);

        // Verify whole-message SIV binding over the full fixed-width recovered stream in constant time
        let expected_siv = self.derive_siv(aad_digest, &recovered_stream);
        all_ok_mask &= expected_siv.ct_eq(&siv);

        if black_box(all_ok_mask) != 1 {
            recovered_stream.zeroize();
            return Err(CryptoError::AuthenticationFailed);
        }
        Ok(recovered_stream[8..8 + safe_len].to_vec())
    }
}
