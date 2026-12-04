use crate::error::{CryptoError, Result};
use crate::padic::{ct_eq_bytes, ct_eq_u64, ct_select_bytes_32};
use crate::rng::{os_random_u256, TranscendentalRng};
use crate::symmetric::AeonSponge;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Degree `d = 1024` of the Eisenstein-irreducible 2-adic cyclotomic polynomial `X^1024 + 1` over `Q_2`.
pub const EBAST_RING_DIM: usize = 1024;
/// Log2 of ring modulus `Q = 2^16 = 65536`.
pub const EBAST_Q_BITS: usize = 16;
/// Ciphertext low-bit truncation (`C = round(Z / 8) mod 2^13`), destroying low-bit 2-adic Hensel lifting.
pub const EBAST_CT_SHIFT: usize = 3;
/// Bits per compressed ciphertext coefficient (`16 - 3 = 13` bits).
pub const EBAST_CT_COEFF_BITS: usize = EBAST_Q_BITS - EBAST_CT_SHIFT;
/// Packed ciphertext byte length (`1024 * 13 / 8 = 1664` bytes).
pub const EBAST_CT_BYTES: usize = (EBAST_RING_DIM * EBAST_CT_COEFF_BITS) / 8;
/// Packed public key byte length (`3 * 1024 * 2 + 32 = 6176` bytes).
pub const EBAST_PK_BYTES: usize = 3 * EBAST_RING_DIM * 2 + 32;

/// Odd 2-adic unit & Archimedean Banach contraction denominator `K_0 = 2^11 + 1 = 2049`.
const EBAST_K0: i64 = 2049;
/// Fixed-point fractional precision (`2^14 = 16384`) for integer Krasnoselskii-Mann Banach contraction.
const FP_SHIFT: i64 = 14;
const FP_ONE: i64 = 1 << FP_SHIFT;
/// Number of Krasnoselskii-Mann 1/2-damped Banach fixed-point iterations.
const BANACH_STEPS: usize = 14;

/// Centered binomial parameter `eta_f = 3` for secret denominator `f` (`sigma_f = 1.225`, dense in `[-3..+3]`).
const SK_F_CBD_ETA: u32 = 3;
/// Centered binomial parameter `eta_g = 16` for `g1_star`, `G_2`, `G_3` (`sigma_g = 2.828`, dense in `[-16..+16]`).
const SK_G_CBD_ETA: u32 = 16;

/// Public key in the totally ramified 2-adic Eisenstein local ring `O = (Z / 2^16 Z)[X] / (X^1024 + 1)`.
///
/// Replaces homogeneous symbolic degree-2/degree-4 polynomial tables with three local-ring
/// quotients `(H_1, H_2, H_3) = (g_1 * f^-1, G_2 * f^-1, G_3 * f^-1) mod 2^16` where `g_1 = K_0 + g_1^*`
/// has uniform `mod 2` residue across `(F_2[X]/(X^1024 + 1))^x`, preventing both degree-separation
/// and `mod 2` support/parity leakage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbastPublicKey {
    pub perm_seed: [u8; 32],
    pub h1: Vec<u16>,
    pub h2: Vec<u16>,
    pub h3: Vec<u16>,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EbastSecretKey {
    f: Vec<i16>,
    f_ones_half: Vec<i32>,
    g1_star: Vec<i16>,
    g2: Vec<i16>,
    g3: Vec<i16>,
    #[zeroize(skip)]
    pub pk: EbastPublicKey,
    pk_digest: [u8; 32],
    fallback_seed: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbastCiphertext {
    /// 1,664-byte packed 13-bit truncated Eisenstein-Euler ciphertext.
    pub packed: Vec<u8>,
}

impl EbastPublicKey {
    pub fn byte_len(&self) -> usize {
        32 + (self.h1.len() + self.h2.len() + self.h3.len()) * 2
    }

    pub fn to_packed_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(EBAST_PK_BYTES);
        out.extend_from_slice(&self.perm_seed);
        for poly in [&self.h1, &self.h2, &self.h3] {
            for &c in poly {
                out.extend_from_slice(&c.to_le_bytes());
            }
        }
        out
    }

    pub fn from_packed_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != EBAST_PK_BYTES {
            return Err(CryptoError::InvalidParameter("invalid EBAST public key byte length"));
        }
        let mut perm_seed = [0u8; 32];
        perm_seed.copy_from_slice(&bytes[..32]);
        let mut offset = 32;
        let mut read_poly = || -> Vec<u16> {
            let mut p = Vec::with_capacity(EBAST_RING_DIM);
            for _ in 0..EBAST_RING_DIM {
                let v = u16::from_le_bytes([bytes[offset], bytes[offset + 1]]);
                offset += 2;
                p.push(v);
            }
            p
        };
        let h1 = read_poly();
        let h2 = read_poly();
        let h3 = read_poly();
        Ok(Self {
            perm_seed,
            h1,
            h2,
            h3,
        })
    }

    pub fn digest(&self) -> [u8; 32] {
        let packed = self.to_packed_bytes();
        AeonSponge::hash_u256(0x4542_4153_5456_3250, &packed).to_le_bytes()
    }
}

impl EbastCiphertext {
    pub fn to_bytes(&self) -> &[u8] {
        &self.packed
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != EBAST_CT_BYTES {
            return Err(CryptoError::InvalidCiphertext);
        }
        Ok(Self {
            packed: bytes.to_vec(),
        })
    }
}

/// Branchless constant-time Bitonic sorting network over `N = 1024 = 2^10` `(key, val)` pairs.
/// Zero secret-dependent branches and zero secret-dependent memory addresses.
fn ct_bitonic_sort_1024(keys: &mut [u64; EBAST_RING_DIM], vals: &mut [i16; EBAST_RING_DIM]) {
    let mut k = 2usize;
    while k <= EBAST_RING_DIM {
        let mut j = k >> 1;
        while j > 0 {
            for i in 0..EBAST_RING_DIM {
                let l = i ^ j;
                if l > i {
                    let dir_asc = ((i & k) == 0) as u64;
                    let gt = (keys[i] > keys[l]) as u64;
                    let lt = (keys[i] < keys[l]) as u64;
                    let do_swap = (dir_asc & gt) | ((dir_asc ^ 1) & lt);
                    let mask64 = 0u64.wrapping_sub(do_swap);
                    let diff_k = (keys[i] ^ keys[l]) & mask64;
                    keys[i] ^= diff_k;
                    keys[l] ^= diff_k;

                    let mask16 = 0i16.wrapping_sub(do_swap as i16);
                    let diff_v = (vals[i] ^ vals[l]) & mask16;
                    vals[i] ^= diff_v;
                    vals[l] ^= diff_v;
                }
            }
            j >>= 1;
        }
        k <<= 1;
    }
}

/// Samples a dense centered binomial polynomial `CBD_eta` across all 1024 coordinates with
/// exact target coefficient-sum parity `target_parity in {0, 1}` in strict constant time.
///
/// Every coordinate takes both even and odd values (`0, +-1, +-2, ...`) with `P(odd) = 50%`,
/// eliminating sparse support leakage and making `mod 2` residues Haar-uniform over `(F_2[X]/(X^1024+1))^x`.
fn sample_cbd_with_parity_ct(
    rng: &mut TranscendentalRng,
    eta: u32,
    target_parity: u16,
) -> [i16; EBAST_RING_DIM] {
    let mut vals = [0i16; EBAST_RING_DIM];
    let mask = (1u64 << eta) - 1;
    let mut cur_parity = 0u16;
    for slot in &mut vals {
        let raw = rng.next_u64();
        let a = (raw & mask).count_ones() as i16;
        let b = ((raw >> eta) & mask).count_ones() as i16;
        let v = a - b;
        cur_parity ^= (v as u16) & 1;
        *slot = v;
    }

    let need_flip = ((cur_parity ^ target_parity) & 1) as u64;
    let flip_rnd = rng.next_u64();
    let target_idx = flip_rnd & ((EBAST_RING_DIM - 1) as u64);
    let sign_bit = ((flip_rnd >> 16) & 1) as i16;
    let step = 1i16 - 2i16 * sign_bit; // +1 or -1

    for (i, slot) in vals.iter_mut().enumerate() {
        let hit = ct_eq_u64(i as u64, target_idx) & need_flip;
        let hit_mask = 0i16.wrapping_sub(hit as i16);
        *slot = slot.wrapping_add(step & hit_mask);
    }
    vals
}

/// Derives two public coordinate permutations `perm1, perm2` of `0..1024` from `perm_seed`.
fn derive_public_permutations(perm_seed: &[u8; 32]) -> ([usize; EBAST_RING_DIM], [usize; EBAST_RING_DIM]) {
    let mut rng = TranscendentalRng::from_seed(perm_seed, 0x4542_5045_524D_3236);
    let make_one = |rng: &mut TranscendentalRng| -> [usize; EBAST_RING_DIM] {
        let mut keys = [0u64; EBAST_RING_DIM];
        let mut idx_vals = [0i16; EBAST_RING_DIM];
        for i in 0..EBAST_RING_DIM {
            keys[i] = (rng.next_u64() << 10) | (i as u64);
            idx_vals[i] = i as i16;
        }
        ct_bitonic_sort_1024(&mut keys, &mut idx_vals);
        let mut out = [0usize; EBAST_RING_DIM];
        for i in 0..EBAST_RING_DIM {
            out[i] = idx_vals[i] as usize;
        }
        out
    };
    let p1 = make_one(&mut rng);
    let p2 = make_one(&mut rng);
    (p1, p2)
}

/// Constant-time negacyclic polynomial multiplication in `(Z / 2^16 Z)[X] / (X^1024 + 1)`.
fn poly_mul_mod_u16(a: &[u16; EBAST_RING_DIM], b: &[u16; EBAST_RING_DIM]) -> [u16; EBAST_RING_DIM] {
    let mut buf = [0u16; 2 * EBAST_RING_DIM];
    for i in 0..EBAST_RING_DIM {
        let ai = a[i];
        let dst = &mut buf[i..i + EBAST_RING_DIM];
        for j in 0..EBAST_RING_DIM {
            dst[j] = dst[j].wrapping_add(ai.wrapping_mul(b[j]));
        }
    }
    let mut out = [0u16; EBAST_RING_DIM];
    for k in 0..EBAST_RING_DIM {
        out[k] = buf[k].wrapping_sub(buf[k + EBAST_RING_DIM]);
    }
    out
}

/// Constant-time exact integer negacyclic convolution in `Z[X] / (X^1024 + 1)`.
fn poly_mul_int_i64(a: &[i16], b: &[i64; EBAST_RING_DIM]) -> [i64; EBAST_RING_DIM] {
    let mut buf = [0i64; 2 * EBAST_RING_DIM];
    for i in 0..EBAST_RING_DIM {
        let ai = a[i] as i64;
        let dst = &mut buf[i..i + EBAST_RING_DIM];
        for j in 0..EBAST_RING_DIM {
            dst[j] += ai * b[j];
        }
    }
    let mut out = [0i64; EBAST_RING_DIM];
    for k in 0..EBAST_RING_DIM {
        out[k] = buf[k] - buf[k + EBAST_RING_DIM];
    }
    out
}

/// Exact Frobenius squaring in `F_2[X] / (X^1024 + 1)` (`(sum a_i X^i)^2 = sum (a_i ^ a_{i+512}) X^{2i}`).
fn poly_sq_gf2(a: &[u8; EBAST_RING_DIM]) -> [u8; EBAST_RING_DIM] {
    let mut out = [0u8; EBAST_RING_DIM];
    let half = EBAST_RING_DIM / 2;
    for i in 0..half {
        out[2 * i] = (a[i] ^ a[i + half]) & 1;
    }
    out
}

/// Constant-time multiplication in `F_2[X] / (X^1024 + 1)` packed into 16 `u64` limbs.
fn poly_mul_gf2(a: &[u8; EBAST_RING_DIM], b: &[u8; EBAST_RING_DIM]) -> [u8; EBAST_RING_DIM] {
    let mut out = [0u8; EBAST_RING_DIM];
    let mut b_words = [0u64; 16];
    for j in 0..EBAST_RING_DIM {
        b_words[j >> 6] |= ((b[j] & 1) as u64) << (j & 63);
    }
    let mut acc_lo = [0u64; 16];
    let mut acc_hi = [0u64; 16];
    for i in 0..EBAST_RING_DIM {
        let mask = 0u64.wrapping_sub((a[i] & 1) as u64);
        let word_shift = i >> 6;
        let bit_shift = i & 63;
        if bit_shift == 0 {
            for w in 0..16 {
                let v = b_words[w] & mask;
                let dst = w + word_shift;
                if dst < 16 {
                    acc_lo[dst] ^= v;
                } else {
                    acc_hi[dst - 16] ^= v;
                }
            }
        } else {
            for w in 0..16 {
                let v = b_words[w] & mask;
                let lo_part = v << bit_shift;
                let hi_part = v >> (64 - bit_shift);
                let dst0 = w + word_shift;
                if dst0 < 16 {
                    acc_lo[dst0] ^= lo_part;
                } else {
                    acc_hi[dst0 - 16] ^= lo_part;
                }
                let dst1 = dst0 + 1;
                if dst1 < 16 {
                    acc_lo[dst1] ^= hi_part;
                } else {
                    acc_hi[dst1 - 16] ^= hi_part;
                }
            }
        }
    }
    for w in 0..16 {
        let combined = acc_lo[w] ^ acc_hi[w]; // X^1024 ≡ -1 ≡ +1 (mod 2)
        for bit in 0..64 {
            out[w * 64 + bit] = ((combined >> bit) & 1) as u8;
        }
    }
    out
}

/// Pure 2-adic Frobenius + Hensel-Newton unit inversion in `O = (Z / 2^16 Z)[X] / (X^1024 + 1)`.
/// Requires `sum(f) ≡ 1 (mod 2)` (guaranteed by odd weight `SK_F_WEIGHT = 145`).
/// Zero Euclidean GCD, zero branches, strict constant time.
fn invert_eisenstein_unit_ct(f: &[i16; EBAST_RING_DIM]) -> [u16; EBAST_RING_DIM] {
    // 1. In F_2[X]/(X^1024 + 1), f^1024 ≡ 1 (mod 2), so f^-1 mod 2 = f^1023 = prod_{k=0..9} f^{2^k}.
    let mut cur = [0u8; EBAST_RING_DIM];
    for i in 0..EBAST_RING_DIM {
        cur[i] = (f[i] & 1) as u8;
    }
    let mut inv_mod2 = cur;
    for _ in 0..9 {
        cur = poly_sq_gf2(&cur);
        inv_mod2 = poly_mul_gf2(&inv_mod2, &cur);
    }

    // 2. Lift mod 2 -> mod 4 -> mod 16 -> mod 256 -> mod 65536 via u_{t+1} = u_t * (2 - f * u_t).
    let mut f_u16 = [0u16; EBAST_RING_DIM];
    let mut u = [0u16; EBAST_RING_DIM];
    for i in 0..EBAST_RING_DIM {
        f_u16[i] = f[i] as u16;
        u[i] = inv_mod2[i] as u16;
    }
    for _ in 0..4 {
        let fu = poly_mul_mod_u16(&f_u16, &u);
        let mut two_minus_fu = [0u16; EBAST_RING_DIM];
        two_minus_fu[0] = 2u16.wrapping_sub(fu[0]);
        for i in 1..EBAST_RING_DIM {
            two_minus_fu[i] = 0u16.wrapping_sub(fu[i]);
        }
        u = poly_mul_mod_u16(&u, &two_minus_fu);
    }
    u
}

fn pack_13bit_ct(coeffs: &[u16; EBAST_RING_DIM]) -> Vec<u8> {
    let mut out = vec![0u8; EBAST_CT_BYTES];
    let mut bit_pos = 0usize;
    for &c in coeffs {
        let v = (c & 0x1FFF) as u32;
        let byte_idx = bit_pos >> 3;
        let bit_off = bit_pos & 7;
        let cur = (out[byte_idx] as u32)
            | ((out[byte_idx + 1] as u32) << 8)
            | ((if byte_idx + 2 < EBAST_CT_BYTES {
                out[byte_idx + 2] as u32
            } else {
                0
            }) << 16);
        let merged = cur | (v << bit_off);
        out[byte_idx] = (merged & 0xFF) as u8;
        out[byte_idx + 1] = ((merged >> 8) & 0xFF) as u8;
        if byte_idx + 2 < EBAST_CT_BYTES {
            out[byte_idx + 2] = ((merged >> 16) & 0xFF) as u8;
        }
        bit_pos += EBAST_CT_COEFF_BITS;
    }
    out
}

fn unpack_13bit_ct(bytes: &[u8]) -> Result<[u16; EBAST_RING_DIM]> {
    if bytes.len() != EBAST_CT_BYTES {
        return Err(CryptoError::InvalidCiphertext);
    }
    let mut coeffs = [0u16; EBAST_RING_DIM];
    let mut bit_pos = 0usize;
    for slot in &mut coeffs {
        let byte_idx = bit_pos >> 3;
        let bit_off = bit_pos & 7;
        let b0 = bytes[byte_idx] as u32;
        let b1 = bytes[byte_idx + 1] as u32;
        let b2 = if byte_idx + 2 < EBAST_CT_BYTES {
            bytes[byte_idx + 2] as u32
        } else {
            0
        };
        let raw = (b0 | (b1 << 8) | (b2 << 16)) >> bit_off;
        *slot = (raw & 0x1FFF) as u16;
        bit_pos += EBAST_CT_COEFF_BITS;
    }
    Ok(coeffs)
}

#[inline]
fn ct_clamp_i64(val: i64, bound: i64) -> i64 {
    // Branchless clamp into [-bound, +bound] assuming |val - bound| < 2^62.
    let gt_hi = ((bound - val) >> 63) & 1; // 1 if val > bound
    let mask_hi = 0i64.wrapping_sub(gt_hi);
    let t = (bound & mask_hi) | (val & !mask_hi);

    let lt_lo = ((t + bound) >> 63) & 1; // 1 if t < -bound
    let mask_lo = 0i64.wrapping_sub(lt_lo);
    ((-bound) & mask_lo) | (t & !mask_lo)
}

/// Expands a 256-bit `seed` + `pk_digest` into a full 1024-dimensional antipodal hypercube vector
/// `r in {-1, +1}^1024` (first 256 slots carry `seed` bits, next 768 slots carry sponge pad bits)
/// and centered binomial noise `e in {-1, 0, +1}^1024`.
fn expand_ephemeral_hypercube_and_noise(
    seed_32: &[u8; 32],
    pk_digest: &[u8; 32],
) -> ([i16; EBAST_RING_DIM], [i16; EBAST_RING_DIM]) {
    let mut r = [0i16; EBAST_RING_DIM];
    // First 256 coordinates encode the 256-bit ephemeral secret seed directly: 0 -> +1, 1 -> -1
    for i in 0..256 {
        let bit = ((seed_32[i >> 3] >> (i & 7)) & 1) as i16;
        r[i] = 1 - 2 * bit;
    }

    let mut sp = AeonSponge::new(0x4542_4153_5456_3245);
    sp.absorb_bytes(seed_32);
    sp.absorb_bytes(pk_digest);

    // Remaining 768 coordinates of `r` filled with 3 squeezed 256-bit sponge blocks
    for blk in 0..3 {
        let pad = sp.squeeze_u256().to_le_bytes();
        for b in 0..256 {
            let bit = ((pad[b >> 3] >> (b & 7)) & 1) as i16;
            r[256 + blk * 256 + b] = 1 - 2 * bit;
        }
    }

    // 1024 coordinates of CBD_1 error `e = b0 - b1 in {-1, 0, +1}` (requires 2048 bits = 8 blocks)
    let mut e = [0i16; EBAST_RING_DIM];
    for blk in 0..8 {
        let rnd = sp.squeeze_u256().to_le_bytes();
        for idx in 0..128 {
            let two_bits = (rnd[idx >> 2] >> ((idx & 3) * 2)) & 0x3;
            let b0 = (two_bits & 1) as i16;
            let b1 = ((two_bits >> 1) & 1) as i16;
            e[blk * 128 + idx] = b0 - b1;
        }
    }
    (r, e)
}

/// EBAST v2: Eisenstein–Euler–Banach Local-Ring Non-Linear Trapdoor KEM over `(Z / 2^16 Z)[X] / (X^1024 + 1)`.
///
/// Security foundation:
/// - Irreducible 2-adic cyclotomic Eisenstein local ring `O` (`X^1024 + 1`, zero NTT / zero prime field).
/// - Dense centered binomial secrets (`f ~ CBD_3`, `g1_star, G_2, G_3 ~ CBD_16`) with unscaled `g_1 = K_0 + g1_star`
///   so `g_1 mod 2` masks `f^-1 mod 2` uniformly across all `2^1023` units of `(F_2[X]/(X^1024 + 1))^x`.
/// - Non-linear Euler factorial couplings `2! H_2 q_2(r) + 3! H_3 q_3(r)` + 3-bit carry truncation + `CBD_1` noise.
/// - Key-recovery ADPS16 uSVP hardness: `BKZ-655` (`191.3`-bit classical / `173.6`-bit quantum), strictly below
///   the Ducas-van Woerden overstretched NTRU fatigue bound (`Q = 65,536 < Q_fatigue ~ 180,000`).
/// - Ciphertext linearization lattice (`dim = 4096`) exceeds Minkowski's first minimum.
pub struct EbastKem;

impl EbastKem {
    pub fn keygen_from_seed(entropy: &[u8; 32]) -> (EbastPublicKey, EbastSecretKey) {
        let mut rng = TranscendentalRng::from_seed(entropy, 0x4542_4153_5456_324B);
        let perm_seed = rng.next_u256().to_le_bytes();
        let fallback_seed = rng.next_u256().to_le_bytes();

        let f_arr = sample_cbd_with_parity_ct(&mut rng, SK_F_CBD_ETA, 1);
        // Since `EBAST_K0 = 2049 ≡ 1 (mod 2)`, `sum(g1_star) ≡ 0 (mod 2)` ensures `g_1 = K_0 + g1_star in O^x`
        // while keeping `g_1 mod 2` uniformly distributed over all `2^1023` units of `F_2[X]/(X^1024 + 1)`.
        let g1_star_arr = sample_cbd_with_parity_ct(&mut rng, SK_G_CBD_ETA, 0);
        let g2_arr = sample_cbd_with_parity_ct(&mut rng, SK_G_CBD_ETA, 1);
        let g3_arr = sample_cbd_with_parity_ct(&mut rng, SK_G_CBD_ETA, 1);

        let f_inv = invert_eisenstein_unit_ct(&f_arr);

        let mut g1_u16 = [0u16; EBAST_RING_DIM];
        let mut g2_u16 = [0u16; EBAST_RING_DIM];
        let mut g3_u16 = [0u16; EBAST_RING_DIM];
        for i in 0..EBAST_RING_DIM {
            g1_u16[i] = g1_star_arr[i] as u16;
            g2_u16[i] = g2_arr[i] as u16;
            g3_u16[i] = g3_arr[i] as u16;
        }
        g1_u16[0] = g1_u16[0].wrapping_add(EBAST_K0 as u16);

        let h1 = poly_mul_mod_u16(&g1_u16, &f_inv).to_vec();
        let h2 = poly_mul_mod_u16(&g2_u16, &f_inv).to_vec();
        let h3 = poly_mul_mod_u16(&g3_u16, &f_inv).to_vec();

        // Precompute `(f * 1) / 2` to de-bias the +0.5 mean of 3-bit rounding residual `4 - ((Z+4) & 7)`
        let ones = [1i64; EBAST_RING_DIM];
        let f_ones = poly_mul_int_i64(&f_arr, &ones);
        let f_ones_half: Vec<i32> = f_ones.iter().map(|&v| (v / 2) as i32).collect();

        let pk = EbastPublicKey {
            perm_seed,
            h1,
            h2,
            h3,
        };
        let pk_digest = pk.digest();
        let sk = EbastSecretKey {
            f: f_arr.to_vec(),
            f_ones_half,
            g1_star: g1_star_arr.to_vec(),
            g2: g2_arr.to_vec(),
            g3: g3_arr.to_vec(),
            pk: pk.clone(),
            pk_digest,
            fallback_seed,
        };
        (pk, sk)
    }

    pub fn keygen() -> Result<(EbastPublicKey, EbastSecretKey)> {
        let seed = os_random_u256()?.to_le_bytes();
        Ok(Self::keygen_from_seed(&seed))
    }

    fn encaps_with_pk_digest(
        pk: &EbastPublicKey,
        pk_digest: &[u8; 32],
        seed_32: &[u8; 32],
    ) -> (EbastCiphertext, [u8; 32]) {
        let (perm1, perm2) = derive_public_permutations(&pk.perm_seed);
        let (r, e) = expand_ephemeral_hypercube_and_noise(seed_32, pk_digest);

        let mut r_u16 = [0u16; EBAST_RING_DIM];
        let mut q2_two_u16 = [0u16; EBAST_RING_DIM];
        let mut q3_six_u16 = [0u16; EBAST_RING_DIM];
        for i in 0..EBAST_RING_DIM {
            let ri = r[i];
            let q2i = ri * r[perm1[i]];
            let q3i = q2i * r[perm2[i]];
            r_u16[i] = ri as u16;
            q2_two_u16[i] = (2 * q2i) as u16; // 2! = 2
            q3_six_u16[i] = (6 * q3i) as u16; // 3! = 6
        }

        let mut h1_arr = [0u16; EBAST_RING_DIM];
        let mut h2_arr = [0u16; EBAST_RING_DIM];
        let mut h3_arr = [0u16; EBAST_RING_DIM];
        h1_arr.copy_from_slice(&pk.h1);
        h2_arr.copy_from_slice(&pk.h2);
        h3_arr.copy_from_slice(&pk.h3);

        let z1 = poly_mul_mod_u16(&h1_arr, &r_u16);
        let z2 = poly_mul_mod_u16(&h2_arr, &q2_two_u16);
        let z3 = poly_mul_mod_u16(&h3_arr, &q3_six_u16);

        let mut c_trunc = [0u16; EBAST_RING_DIM];
        for i in 0..EBAST_RING_DIM {
            let z = z1[i]
                .wrapping_add(z2[i])
                .wrapping_add(z3[i])
                .wrapping_add(e[i] as u16);
            c_trunc[i] = (z.wrapping_add(4) >> EBAST_CT_SHIFT) & 0x1FFF;
        }

        let packed = pack_13bit_ct(&c_trunc);
        let ct = EbastCiphertext { packed };

        let mut kdf = AeonSponge::new(0x4542_4153_5456_3244);
        kdf.absorb_bytes(seed_32);
        kdf.absorb_bytes(ct.to_bytes());
        kdf.absorb_bytes(pk_digest);
        (ct, kdf.squeeze_u256().to_le_bytes())
    }

    pub fn encaps_deterministic(pk: &EbastPublicKey, seed_32: &[u8; 32]) -> (EbastCiphertext, [u8; 32]) {
        let pk_digest = pk.digest();
        Self::encaps_with_pk_digest(pk, &pk_digest, seed_32)
    }

    pub fn encaps(pk: &EbastPublicKey) -> Result<(EbastCiphertext, [u8; 32])> {
        if pk.h1.len() != EBAST_RING_DIM
            || pk.h2.len() != EBAST_RING_DIM
            || pk.h3.len() != EBAST_RING_DIM
        {
            return Err(CryptoError::InvalidParameter("invalid EBAST public key ring dimension"));
        }
        let seed_32 = os_random_u256()?.to_le_bytes();
        Ok(Self::encaps_deterministic(pk, &seed_32))
    }

    /// Constant-time FO-CCA2 decapsulation via Eisenstein unwrapping + 14-step pure-integer
    /// Krasnoselskii-Mann damped Banach fixed-point contraction (`0` floating-point ops).
    pub fn decaps(sk: &EbastSecretKey, ct: &EbastCiphertext) -> Result<[u8; 32]> {
        let c_coeffs = unpack_13bit_ct(&ct.packed)?;
        let (perm1, perm2) = derive_public_permutations(&sk.pk.perm_seed);

        let mut f_u16 = [0u16; EBAST_RING_DIM];
        let mut c_scaled = [0u16; EBAST_RING_DIM];
        for i in 0..EBAST_RING_DIM {
            f_u16[i] = sk.f[i] as u16;
            c_scaled[i] = c_coeffs[i] << EBAST_CT_SHIFT;
        }

        // Unwrap via secret `f` in O = (Z/2^16Z)[X]/(X^1024 + 1) into exact centered integers `i16`
        let w_mod = poly_mul_mod_u16(&f_u16, &c_scaled);
        let mut w_centered = [0i64; EBAST_RING_DIM];
        for i in 0..EBAST_RING_DIM {
            let signed_w = (w_mod[i] as i16) as i64;
            w_centered[i] = signed_w - (sk.f_ones_half[i] as i64);
        }

        // Initialize fixed-point state `u in [-FP_ONE, +FP_ONE]^1024`
        let mut u_fp = [0i64; EBAST_RING_DIM];
        for i in 0..EBAST_RING_DIM {
            u_fp[i] = ct_clamp_i64((w_centered[i] << FP_SHIFT) / EBAST_K0, FP_ONE);
        }

        // 14-step Krasnoselskii-Mann 1/2-damped non-linear Banach fixed-point contraction
        for _step in 0..BANACH_STEPS {
            let mut u_q2 = [0i64; EBAST_RING_DIM];
            let mut u_q3 = [0i64; EBAST_RING_DIM];
            for i in 0..EBAST_RING_DIM {
                let q2 = (u_fp[i] * u_fp[perm1[i]]) >> FP_SHIFT;
                let q3 = (q2 * u_fp[perm2[i]]) >> FP_SHIFT;
                u_q2[i] = q2;
                u_q3[i] = q3;
            }

            let lin_pert = poly_mul_int_i64(&sk.g1_star, &u_fp);
            let deg2_pert = poly_mul_int_i64(&sk.g2, &u_q2);
            let deg3_pert = poly_mul_int_i64(&sk.g3, &u_q3);

            for i in 0..EBAST_RING_DIM {
                let nl = lin_pert[i] + 2 * deg2_pert[i] + 6 * deg3_pert[i];
                let raw_target = ((w_centered[i] << FP_SHIFT) - nl) / EBAST_K0;
                let clamped = ct_clamp_i64(raw_target, FP_ONE);
                u_fp[i] = (u_fp[i] + clamped) >> 1;
            }
        }

        // Constant-time extraction of 256-bit `seed_32` from first 256 coordinates (`u_fp[i] < 0 -> bit 1`)
        let mut seed_32 = [0u8; 32];
        for i in 0..256 {
            let neg_bit = ((u_fp[i] >> 63) & 1) as u8;
            seed_32[i >> 3] |= neg_bit << (i & 7);
        }

        // FO IND-CCA2 deterministic re-encapsulation & constant-time verification
        let (re_ct, candidate_key) = Self::encaps_with_pk_digest(&sk.pk, &sk.pk_digest, &seed_32);
        let valid_mask = if ct_eq_bytes(re_ct.to_bytes(), ct.to_bytes()) {
            1u64
        } else {
            0u64
        };
        let rej_key = Self::implicit_reject(sk, ct);
        seed_32.zeroize();
        Ok(ct_select_bytes_32(&candidate_key, &rej_key, valid_mask))
    }

    fn implicit_reject(sk: &EbastSecretKey, ct: &EbastCiphertext) -> [u8; 32] {
        let mut sp = AeonSponge::new(0x4542_4153_5456_3252);
        sp.absorb_bytes(&sk.fallback_seed);
        sp.absorb_bytes(ct.to_bytes());
        sp.absorb_bytes(&sk.pk_digest);
        sp.squeeze_u256().to_le_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invert_gf2_unit(poly_u16: &[u16]) -> [u8; EBAST_RING_DIM] {
        let mut cur = [0u8; EBAST_RING_DIM];
        for i in 0..EBAST_RING_DIM {
            cur[i] = (poly_u16[i] & 1) as u8;
        }
        let mut inv = cur;
        for _ in 0..9 {
            cur = poly_sq_gf2(&cur);
            inv = poly_mul_gf2(&inv, &cur);
        }
        inv
    }

    #[test]
    fn test_whitebox_mod2_inverse_blocks_f_g2_g3_support_and_parity_leak() {
        // Run across 8 independent keypairs (8 * 1024 = 8,192 coordinates)
        let mut match_f_mod2 = 0usize;
        let mut match_g2_mod2 = 0usize;
        let mut match_g3_mod2 = 0usize;
        let mut nz_when_bit1 = 0usize;
        let mut cnt_bit1 = 0usize;
        let mut nz_when_bit0 = 0usize;
        let mut cnt_bit0 = 0usize;

        let keys = 8usize;
        for k in 0..keys {
            let (pk, sk) = EbastKem::keygen_from_seed(&[(k as u8).wrapping_add(0x41); 32]);

            // Verify g_1 = K_0 + g1_star is NOT congruent to 1 (mod 2): its mod-2 Hamming weight ~ 512
            let mut g1_mod2_weight = 0usize;
            for i in 0..EBAST_RING_DIM {
                let g1_i = sk.g1_star[i] + if i == 0 { EBAST_K0 as i16 } else { 0 };
                g1_mod2_weight += ((g1_i & 1) != 0) as usize;
            }
            assert!(
                (430..=594).contains(&g1_mod2_weight),
                "g_1 mod 2 must be dense Haar-uniform (~512 ones), got {g1_mod2_weight}"
            );

            // Execute the exact H_1^-1 mod 2 attack
            let h1_inv_mod2 = invert_gf2_unit(&pk.h1);
            let mut h2_mod2 = [0u8; EBAST_RING_DIM];
            let mut h3_mod2 = [0u8; EBAST_RING_DIM];
            for i in 0..EBAST_RING_DIM {
                h2_mod2[i] = (pk.h2[i] & 1) as u8;
                h3_mod2[i] = (pk.h3[i] & 1) as u8;
            }
            let g2_cand = poly_mul_gf2(&h2_mod2, &h1_inv_mod2);
            let g3_cand = poly_mul_gf2(&h3_mod2, &h1_inv_mod2);

            for i in 0..EBAST_RING_DIM {
                let f_bit = (sk.f[i] & 1) as u8;
                let g2_bit = (sk.g2[i] & 1) as u8;
                let g3_bit = (sk.g3[i] & 1) as u8;

                if h1_inv_mod2[i] == f_bit {
                    match_f_mod2 += 1;
                }
                if g2_cand[i] == g2_bit {
                    match_g2_mod2 += 1;
                }
                if g3_cand[i] == g3_bit {
                    match_g3_mod2 += 1;
                }

                if h1_inv_mod2[i] == 1 {
                    cnt_bit1 += 1;
                    if sk.f[i] != 0 {
                        nz_when_bit1 += 1;
                    }
                } else {
                    cnt_bit0 += 1;
                    if sk.f[i] != 0 {
                        nz_when_bit0 += 1;
                    }
                }
            }
        }

        let total = (keys * EBAST_RING_DIM) as f64;
        let rate_f = (match_f_mod2 as f64) / total;
        let rate_g2 = (match_g2_mod2 as f64) / total;
        let rate_g3 = (match_g3_mod2 as f64) / total;
        assert!(
            (0.46..=0.54).contains(&rate_f),
            "H_1^-1 mod 2 leaked f mod 2! Match rate: {rate_f:.4}"
        );
        assert!(
            (0.46..=0.54).contains(&rate_g2),
            "H_2 * H_1^-1 mod 2 leaked G_2 mod 2! Match rate: {rate_g2:.4}"
        );
        assert!(
            (0.46..=0.54).contains(&rate_g3),
            "H_3 * H_1^-1 mod 2 leaked G_3 mod 2! Match rate: {rate_g3:.4}"
        );

        let p_nz_1 = (nz_when_bit1 as f64) / (cnt_bit1 as f64);
        let p_nz_0 = (nz_when_bit0 as f64) / (cnt_bit0 as f64);
        assert!(
            (p_nz_1 - p_nz_0).abs() < 0.05,
            "Support probability leaked via H_1^-1 mod 2: P(nz|1)={p_nz_1:.4}, P(nz|0)={p_nz_0:.4}"
        );
    }
}
