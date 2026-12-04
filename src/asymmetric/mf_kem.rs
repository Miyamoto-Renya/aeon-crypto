use crate::error::{CryptoError, Result};
use crate::padic::{ct_eq_bytes, ct_select_bytes_32, U256};
use crate::rng::{os_random_u256, TranscendentalRng};
use crate::symmetric::{Aeon256, AeonSponge};
use core::hint::black_box;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Full 128-bit security dimension (`n = 640`, matching FrodoKEM-640 dimension).
/// Worst-case error bound: `2 * 640 * (2 + 16) * 2 + 2 + 4096 = 50,178 < floor(524287 / 8) = 65,535` -> 0% DFR!
pub const MF_Q_MOD: u32 = (1 << 19) - 1; // 524,287
pub const MF_DIM_N: usize = 640;
pub const MF_BAR_M: usize = 8;
pub const MF_BAR_K: usize = 16;
const TRUNC_P: u32 = 5;   // 14-bit compressed elements (|r_P| <= 16)
const TRUNC_C2: u32 = 13; // 6-bit compressed hints (|r_C2| <= 4096)

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfPublicKey {
    pub pub_seed: [u8; 32],
    pub p_mat: Vec<u16>, // 640 * 8 = 5,120 entries (14-bit each)
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MfSecretKey {
    s_a: Vec<i8>, // 640 * 8 entries in [-2, 2]
    #[zeroize(skip)]
    pub pk: MfPublicKey,
    pk_digest: [u8; 32],
    fallback_seed: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfCiphertext {
    pub c1_mat: Vec<u16>, // 640 * 16 = 10,240 entries (14-bit each)
    pub c2_mat: Vec<u8>,  // 8 * 16 = 128 entries (6-bit each)
}

impl MfPublicKey {
    /// Packs the public key into 8,992 bytes (32B seed + 5120 * 14-bit packed).
    pub fn to_packed_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + (MF_DIM_N * MF_BAR_M * 14) / 8);
        out.extend_from_slice(&self.pub_seed);
        for grp in self.p_mat.chunks_exact(4) {
            let mut acc = 0u64;
            for (i, &v) in grp.iter().enumerate() {
                acc |= ((v & 0x3FFF) as u64) << (14 * i);
            }
            out.extend_from_slice(&acc.to_le_bytes()[..7]);
        }
        out
    }
}

impl MfCiphertext {
    /// Packs the ciphertext into 18,016 bytes (10240 * 14-bit + 128 * 6-bit).
    pub fn to_packed_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity((MF_DIM_N * MF_BAR_K * 14) / 8 + (MF_BAR_M * MF_BAR_K * 6) / 8);
        for grp in self.c1_mat.chunks_exact(4) {
            let mut acc = 0u64;
            for (i, &v) in grp.iter().enumerate() {
                acc |= ((v & 0x3FFF) as u64) << (14 * i);
            }
            out.extend_from_slice(&acc.to_le_bytes()[..7]);
        }
        for grp in self.c2_mat.chunks_exact(4) {
            let mut acc = 0u32;
            for (i, &v) in grp.iter().enumerate() {
                acc |= ((v & 0x3F) as u32) << (6 * i);
            }
            out.extend_from_slice(&acc.to_le_bytes()[..3]);
        }
        out
    }
}

#[inline]
fn compress_cut_ct(val_q: u32, shift: u32) -> u16 {
    let half = 1u32 << (shift - 1);
    let max_bucket = (MF_Q_MOD - 1) >> shift;
    let b = (black_box(val_q) + half) >> shift;
    // Branchless wrap to 0 if b > max_bucket
    let diff = max_bucket.wrapping_sub(b);
    let gt = (diff >> 31) & 1; // 1 if b > max_bucket
    let keep_mask = gt.wrapping_sub(1); // 0 if gt==1, 0xFFFF_FFFF if gt==0
    (b & keep_mask) as u16
}

#[inline]
fn decompress_lift(bucket: u16, shift: u32) -> i64 {
    (((bucket as u32) << shift) % MF_Q_MOD) as i64
}

/// Samples centered Mahler difference entries in `[-2, 2]` in constant time.
fn sample_mahler_bounded_2(seed: &[u8; 32], tag: u64, count: usize) -> Vec<i8> {
    let mut nonce = [0u8; 32];
    nonce[..8].copy_from_slice(&tag.to_le_bytes());
    let stream = Aeon256::new(seed, &nonce);
    let byte_len = count.div_ceil(2);
    let mut buf = vec![0u8; byte_len];
    stream.apply_keystream(&mut buf);

    let mut out = Vec::with_capacity(count);
    for &b in &buf {
        for nib in [b & 0x0F, b >> 4] {
            if out.len() >= count {
                break;
            }
            let pos = ((nib & 1) + ((nib >> 1) & 1)) as i8;
            let neg = (((nib >> 2) & 1) + ((nib >> 3) & 1)) as i8;
            out.push(pos - neg);
        }
    }
    out
}

/// Expands the 32-byte public seed into `640 x 640` entries over `Z_Q` using AEON-256 stream generation.
fn expand_public_matrix(pub_seed: &[u8; 32]) -> Vec<i64> {
    let nonce = *b"MF-KEM-640-PUBLIC-MATRIX-EXPAND!";
    let cipher = Aeon256::new(pub_seed, &nonce);
    let total = MF_DIM_N * MF_DIM_N;
    // 12 entries (21 bits each) per 256-bit block -> 34,134 blocks
    let num_blocks = total.div_ceil(12);
    let mut raw = vec![0u8; num_blocks * 32];
    cipher.apply_keystream(&mut raw);

    let mut out = Vec::with_capacity(total);
    for blk in raw.chunks_exact(32) {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(blk);
        let mut w = U256::from_le_bytes(&arr);
        for _ in 0..12 {
            if out.len() >= total {
                break;
            }
            let val = (w.0[0] & 0x1F_FFFF) as u32;
            out.push((val % MF_Q_MOD) as i64);
            w = w.shr_bits(21);
        }
    }
    out
}

fn digest_pk(pk: &MfPublicKey) -> [u8; 32] {
    AeonSponge::hash_u256(0x4D46_3634_305F_504B, &pk.to_packed_bytes()).to_le_bytes()
}

fn digest_ct(ct: &MfCiphertext) -> [u8; 32] {
    AeonSponge::hash_u256(0x4D46_3634_305F_4354, &ct.to_packed_bytes()).to_le_bytes()
}

/// MF-KEM (n = 640): Full 128-bit security Cross-Radix KEM with 0% decryption failure rate.
pub struct MfKem256;

impl MfKem256 {
    pub fn keygen_from_seed(entropy: &[u8; 32]) -> (MfPublicKey, MfSecretKey) {
        let mut rng = TranscendentalRng::from_seed(entropy, 0x4D46_3634_304B);
        let pub_seed = rng.next_u256().to_le_bytes();
        let sk_seed = rng.next_u256().to_le_bytes();
        let fallback_seed = rng.next_u256().to_le_bytes();

        let mat = expand_public_matrix(&pub_seed);
        let s_a = sample_mahler_bounded_2(&sk_seed, 0x01, MF_DIM_N * MF_BAR_M);
        let e_a = sample_mahler_bounded_2(&sk_seed, 0x02, MF_DIM_N * MF_BAR_M);

        let q = MF_Q_MOD as i64;
        // Compute M^T * S_A + E_A in cache-friendly row-major order over M
        let mut acc_mat: Vec<i64> = e_a.iter().map(|&e| e as i64).collect();
        for r in 0..MF_DIM_N {
            let m_row = &mat[r * MF_DIM_N..(r + 1) * MF_DIM_N];
            let sa_row = &s_a[r * MF_BAR_M..(r + 1) * MF_BAR_M];
            for i in 0..MF_DIM_N {
                let m_ri = m_row[i];
                let dst = &mut acc_mat[i * MF_BAR_M..(i + 1) * MF_BAR_M];
                for m in 0..MF_BAR_M {
                    dst[m] += m_ri * (sa_row[m] as i64);
                }
            }
        }

        let p_mat: Vec<u16> = acc_mat
            .into_iter()
            .map(|v| compress_cut_ct(v.rem_euclid(q) as u32, TRUNC_P))
            .collect();

        let pk = MfPublicKey { pub_seed, p_mat };
        let pk_digest = digest_pk(&pk);
        let sk = MfSecretKey {
            s_a,
            pk: pk.clone(),
            pk_digest,
            fallback_seed,
        };
        (pk, sk)
    }

    pub fn keygen() -> Result<(MfPublicKey, MfSecretKey)> {
        let seed = os_random_u256()?.to_le_bytes();
        Ok(Self::keygen_from_seed(&seed))
    }

    pub fn encaps_deterministic(pk: &MfPublicKey, coin: &[u8; 32]) -> (MfCiphertext, [u8; 32]) {
        let pk_digest = digest_pk(pk);
        let mut sp = AeonSponge::new(0x4D46_3634_3045_4E43);
        sp.absorb_bytes(coin);
        sp.absorb_bytes(&pk_digest);
        let r_seed = sp.squeeze_u256().to_le_bytes();

        let mat = expand_public_matrix(&pk.pub_seed);
        let s_b = sample_mahler_bounded_2(&r_seed, 0x11, MF_DIM_N * MF_BAR_K);
        let e_b = sample_mahler_bounded_2(&r_seed, 0x12, MF_DIM_N * MF_BAR_K);
        let e_v = sample_mahler_bounded_2(&r_seed, 0x13, MF_BAR_M * MF_BAR_K);

        let q = MF_Q_MOD as i64;
        let mut acc_c1: Vec<i64> = e_b.iter().map(|&e| e as i64).collect();
        for r in 0..MF_DIM_N {
            let m_row = &mat[r * MF_DIM_N..(r + 1) * MF_DIM_N];
            let dst = &mut acc_c1[r * MF_BAR_K..(r + 1) * MF_BAR_K];
            for j in 0..MF_DIM_N {
                let m_rj = m_row[j];
                let sb_row = &s_b[j * MF_BAR_K..(j + 1) * MF_BAR_K];
                for k in 0..MF_BAR_K {
                    dst[k] += m_rj * (sb_row[k] as i64);
                }
            }
        }
        let c1_mat: Vec<u16> = acc_c1
            .into_iter()
            .map(|v| compress_cut_ct(v.rem_euclid(q) as u32, TRUNC_P))
            .collect();

        let pk_lifted: Vec<i64> = pk
            .p_mat
            .iter()
            .map(|&b| decompress_lift(b, TRUNC_P))
            .collect();
        let coin_u = U256::from_le_bytes(coin);
        let step_q4 = (MF_Q_MOD / 4) as i64;
        let mut c2_mat = vec![0u8; MF_BAR_M * MF_BAR_K];

        let mut slot_idx = 0usize;
        for m in 0..MF_BAR_M {
            for k in 0..MF_BAR_K {
                let mut acc = e_v[m * MF_BAR_K + k] as i64;
                for i in 0..MF_DIM_N {
                    acc += pk_lifted[i * MF_BAR_M + m] * (s_b[i * MF_BAR_K + k] as i64);
                }
                let b0 = coin_u.bit(2 * slot_idx) as i64;
                let b1 = coin_u.bit(2 * slot_idx + 1) as i64;
                let two_bits = b0 | (b1 << 1);
                slot_idx += 1;

                let v_val = (acc + two_bits * step_q4).rem_euclid(q) as u32;
                c2_mat[m * MF_BAR_K + k] = compress_cut_ct(v_val, TRUNC_C2) as u8;
            }
        }

        let ct = MfCiphertext { c1_mat, c2_mat };
        let ct_digest = digest_ct(&ct);

        let mut kdf = AeonSponge::new(0x4D46_5353_4B44_4632);
        kdf.absorb_bytes(coin);
        kdf.absorb_bytes(&ct_digest);
        kdf.absorb_bytes(&pk_digest);
        (ct, kdf.squeeze_u256().to_le_bytes())
    }

    pub fn encaps(pk: &MfPublicKey) -> Result<(MfCiphertext, [u8; 32])> {
        let coin = os_random_u256()?.to_le_bytes();
        Ok(Self::encaps_deterministic(pk, &coin))
    }

    /// Constant-time decapsulation with branchless closest-lattice-center selection and implicit rejection.
    pub fn decaps(sk: &MfSecretKey, ct: &MfCiphertext) -> Result<[u8; 32]> {
        if ct.c1_mat.len() != MF_DIM_N * MF_BAR_K || ct.c2_mat.len() != MF_BAR_M * MF_BAR_K {
            return Err(CryptoError::InvalidCiphertext);
        }
        let q = MF_Q_MOD as i64;
        let half_q = q / 2;
        let step_q4 = (MF_Q_MOD / 4) as i64;
        let c1_lifted: Vec<i64> = ct
            .c1_mat
            .iter()
            .map(|&b| decompress_lift(b, TRUNC_P))
            .collect();

        let mut rec_limbs = [0u64; 4];
        let mut slot_idx = 0usize;

        for m in 0..MF_BAR_M {
            for k in 0..MF_BAR_K {
                let mut approx = 0i64;
                for r in 0..MF_DIM_N {
                    approx += c1_lifted[r * MF_BAR_K + k] * (sk.s_a[r * MF_BAR_M + m] as i64);
                }
                let c2_val = decompress_lift(ct.c2_mat[m * MF_BAR_K + k] as u16, TRUNC_C2);
                let diff = (c2_val - approx).rem_euclid(q);

                // Branchless minimum-distance selection over t in {0, 1, 2, 3}
                let mut best_t = 0u64;
                let mut best_dist = q as u64;
                for t in 0..4u64 {
                    let center = (t as i64) * step_q4;
                    let raw_d = (diff - center).rem_euclid(q);
                    let wrapped_d = q - raw_d;
                    let gt_half = (((half_q - raw_d) >> 63) & 1) as u64;
                    let mask_h = 0u64.wrapping_sub(gt_half);
                    let d = (raw_d as u64) ^ (mask_h & ((raw_d as u64) ^ (wrapped_d as u64)));

                    let lt = (((d as i64) - (best_dist as i64)) >> 63) as u64 & 1;
                    let mask_lt = 0u64.wrapping_sub(lt);
                    best_dist ^= mask_lt & (best_dist ^ d);
                    best_t ^= mask_lt & (best_t ^ t);
                }
                let bit_pos = 2 * slot_idx;
                rec_limbs[bit_pos / 64] |= best_t << (bit_pos % 64);
                slot_idx += 1;
            }
        }

        let mut rec_coin = U256(rec_limbs).to_le_bytes();
        let (re_ct, _) = Self::encaps_deterministic(&sk.pk, &rec_coin);

        let re_packed = re_ct.to_packed_bytes();
        let ct_packed = ct.to_packed_bytes();
        let ct_match = if ct_eq_bytes(&re_packed, &ct_packed) { 1u64 } else { 0u64 };

        let ct_digest = AeonSponge::hash_u256(0x4D46_3634_305F_4354, &ct_packed).to_le_bytes();

        let mut kdf_ok = AeonSponge::new(0x4D46_5353_4B44_4632);
        kdf_ok.absorb_bytes(&rec_coin);
        kdf_ok.absorb_bytes(&ct_digest);
        kdf_ok.absorb_bytes(&sk.pk_digest);
        let key_ok = kdf_ok.squeeze_u256().to_le_bytes();

        let mut kdf_rej = AeonSponge::new(0x4D46_5245_4A45_4354);
        kdf_rej.absorb_bytes(&sk.fallback_seed);
        kdf_rej.absorb_bytes(&ct_digest);
        kdf_rej.absorb_bytes(&sk.pk_digest);
        let key_rej = kdf_rej.squeeze_u256().to_le_bytes();

        rec_coin.zeroize();
        Ok(ct_select_bytes_32(&key_ok, &key_rej, ct_match))
    }
}
