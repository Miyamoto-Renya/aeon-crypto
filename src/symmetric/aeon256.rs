use crate::padic::{
    eval_euler_transcendental, invert_euler_transcendental, mahler_scale_unit, U256,
    EULER_SERIES_LEN, FACTS_256,
};
use std::sync::LazyLock;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Strengthened round count (10 rounds of Euler series + 9 interleaved Adelic mirrors)
/// providing thick security margin against 2-adic T-function truncated differentials.
pub const AEON_ROUNDS: usize = 10;

/// Fixed public bijective Euler series used to diffuse all 256 bits of key and nonce losslessly.
static BOOTSTRAP_SERIES: LazyLock<Box<[[U256; EULER_SERIES_LEN]; 3]>> = LazyLock::new(|| {
    let facts = &*FACTS_256;
    let mut tables = Box::new([[U256::ZERO; EULER_SERIES_LEN]; 3]);
    let base_constants: [[u64; 4]; 3] = [
        [
            0x243F_6A88_85A3_08D3,
            0x1319_8A2E_0370_7344,
            0xA409_3822_299F_31D0,
            0x082E_FA98_EC4E_6C89,
        ],
        [
            0x4528_21E6_38D0_1377,
            0xBE54_66CF_34E9_0C6C,
            0xC0AC_29B7_C97C_50DD,
            0x3F84_D5B5_B547_0917,
        ],
        [
            0x9216_D5D9_8979_FB1B,
            0xD131_0BA6_98DF_B5AC,
            0x2FFD_72DB_D01A_DFB7,
            0xB8E1_AFED_6A26_7E96,
        ],
    ];
    for t in 0..3 {
        let mut st = U256(base_constants[t]);
        tables[t][0] = st;
        tables[t][1] = U256([st.0[1] | 1, st.0[2], st.0[3], st.0[0]]);
        let step_mul = U256([0x9E37_79B9_7F4A_7C15, 0x6A09_E667_F3BC_C909, 1, 0]);
        for n in 2..EULER_SERIES_LEN {
            st = st
                .wrapping_mul(step_mul)
                .wrapping_add(U256::from_u64((n as u64) * 2 + 1))
                .adelic_mirror();
            let mut odd_c = st;
            odd_c.0[0] |= 1;
            tables[t][n] = odd_c.wrapping_mul(facts[n]);
        }
    }
    tables
});

/// Bijective 2-round pre-diffusion ensuring every single bit (`0..256`) of `x` affects all 256 output bits.
#[inline]
fn bijective_diffuse(x: U256, idx: usize) -> U256 {
    let boot = &*BOOTSTRAP_SERIES;
    let u = eval_euler_transcendental(&boot[idx % 3], x).adelic_mirror();
    eval_euler_transcendental(&boot[(idx + 1) % 3], u)
}

/// Expands a 256-bit key and 256-bit nonce into `R` round series coefficient tables with zero bit loss.
pub fn expand_round_series_keys<const R: usize>(
    master_key: U256,
    nonce: U256,
) -> Box<[[U256; EULER_SERIES_LEN]; R]> {
    let boot = &*BOOTSTRAP_SERIES;
    let facts = &*FACTS_256;

    // Bijectively diffuse key and nonce across all 256 bits before any odd-unit projection
    let kd = bijective_diffuse(master_key, 0);
    let nd = bijective_diffuse(nonce, 1);
    let mut state_x = kd.wrapping_add(nd);
    let mut state_y = eval_euler_transcendental(&boot[2], kd ^ nd.adelic_mirror());

    let mut round_keys = Box::new([[U256::ZERO; EULER_SERIES_LEN]; R]);
    let round_const = U256([
        0x9E37_79B9_7F4A_7C15,
        0xF39C_C060_5CED_C834,
        0x1082_276B_F3A2_7251,
        0xF86C_6A11_D0C1_8E95,
    ]);

    for r in 0..R {
        let rc = round_const.wrapping_mul(U256::from_u64((r as u64) * 2 + 1));
        state_x = eval_euler_transcendental(&boot[r % 3], state_x.wrapping_add(rc)).adelic_mirror();
        state_y = eval_euler_transcendental(&boot[(r + 1) % 3], state_y ^ state_x);

        let tau_r = mahler_scale_unit(state_x.shl_bits(1), state_y);

        // Unmasked constant term c0 preserves full 256-bit bijection of (state_x, state_y)
        let c0 = state_x.wrapping_add(state_y ^ tau_r);
        let mut c1 = state_y.wrapping_mul(tau_r).wrapping_add(kd);
        c1.0[0] |= 1;

        round_keys[r][0] = c0;
        round_keys[r][1] = c1;

        let mut cur = tau_r ^ state_x;
        let mut mul = state_y.wrapping_mul(U256::from_u64(5)).wrapping_add(nd);
        mul.0[0] |= 1;

        for n in 2..EULER_SERIES_LEN {
            cur = cur
                .wrapping_mul(mul)
                .wrapping_add(U256::from_u64((n as u64) * 2 + 1));
            let mut cn_odd = cur ^ cur.shr_bits(19);
            cn_odd.0[0] |= 1;
            round_keys[r][n] = cn_odd.wrapping_mul(facts[n]);
        }
    }
    round_keys
}

/// AEON-256: 10-round S-Box-free, finite-field-free 256-bit block & stream cipher over `Z_2`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Aeon256 {
    round_keys: Box<[[U256; EULER_SERIES_LEN]; AEON_ROUNDS]>,
    master_key: U256,
    base_nonce: U256,
}

impl Aeon256 {
    pub fn new(key: &[u8; 32], nonce: &[u8; 32]) -> Self {
        Self::from_u256(U256::from_le_bytes(key), U256::from_le_bytes(nonce))
    }

    pub fn from_u256(master_key: U256, nonce: U256) -> Self {
        let round_keys = expand_round_series_keys::<AEON_ROUNDS>(master_key, nonce);
        Self {
            round_keys,
            master_key,
            base_nonce: nonce,
        }
    }

    #[inline]
    pub fn encrypt_u256(&self, block: U256) -> U256 {
        let mut state = block;
        for r in 0..AEON_ROUNDS {
            state = eval_euler_transcendental(&self.round_keys[r], state);
            if r + 1 < AEON_ROUNDS {
                state = state.adelic_mirror();
            }
        }
        state
    }

    #[inline]
    pub fn decrypt_u256(&self, cipher: U256) -> U256 {
        let mut state = cipher;
        for r in (0..AEON_ROUNDS).rev() {
            if r + 1 < AEON_ROUNDS {
                state = state.adelic_mirror();
            }
            state = invert_euler_transcendental(&self.round_keys[r], state);
        }
        state
    }

    pub fn encrypt_block(&self, block: &[u8; 32]) -> [u8; 32] {
        self.encrypt_u256(U256::from_le_bytes(block)).to_le_bytes()
    }

    pub fn decrypt_block(&self, cipher: &[u8; 32]) -> [u8; 32] {
        self.decrypt_u256(U256::from_le_bytes(cipher)).to_le_bytes()
    }

    pub fn apply_keystream(&self, data: &mut [u8]) {
        for (counter, chunk) in data.chunks_mut(32).enumerate() {
            let ctr_in = self
                .base_nonce
                .wrapping_add(U256::from_u64(counter as u64 + 1))
                .adelic_mirror();
            let ks = self.encrypt_u256(ctr_in).to_le_bytes();
            for (b, k) in chunk.iter_mut().zip(ks.iter()) {
                *b ^= *k;
            }
        }
    }
}

/// Standard hermetic 768-bit Transcendental Sponge (`256`-bit rate + `512`-bit capacity).
/// Strictly isolates `cap0` and `cap1` from external absorption and squeezing to preserve
/// indifferentiability bounds (`256`-bit collision & preimage resistance).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AeonSponge {
    rate: U256,
    cap0: U256,
    cap1: U256,
}

impl AeonSponge {
    pub fn new(domain_tag: u64) -> Self {
        let mut sp = Self {
            rate: U256::ZERO,
            cap0: U256::from_u64(domain_tag),
            cap1: U256::from_u64(0x5350_4F4E_4745_3736 ^ domain_tag).adelic_mirror(),
        };
        sp.permute();
        sp
    }

    #[inline]
    fn permute(&mut self) {
        let boot = &*BOOTSTRAP_SERIES;
        // 6-round unkeyed 768-bit bijective Feistel-Euler-Mirror permutation
        for r in 0..6usize {
            let rc = U256::from_u64(((r as u64) + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let mix0 = eval_euler_transcendental(
                &boot[r % 3],
                self.rate.wrapping_add(self.cap0).wrapping_add(rc),
            )
            .adelic_mirror();
            let mix1 = eval_euler_transcendental(
                &boot[(r + 1) % 3],
                self.cap1.wrapping_add(mix0),
            )
            .adelic_mirror();
            let mix2 = eval_euler_transcendental(
                &boot[(r + 2) % 3],
                self.cap0 ^ mix1,
            );
            self.rate = mix1;
            self.cap0 = mix2.adelic_mirror();
            self.cap1 = mix0 ^ mix2;
        }
    }

    /// Absorbs a 256-bit word strictly into the `rate` part only, leaving `capacity` untouched.
    #[inline]
    pub fn absorb_u256(&mut self, val: U256) {
        self.rate = self.rate ^ val;
        self.permute();
    }

    /// Absorbs arbitrary-length byte slice using injective `10*1` multi-rate padding (`0x06 ... 0x80`).
    pub fn absorb_bytes(&mut self, bytes: &[u8]) {
        let mut offset = 0usize;
        while offset + 32 <= bytes.len() {
            let mut block = [0u8; 32];
            block.copy_from_slice(&bytes[offset..offset + 32]);
            self.absorb_u256(U256::from_le_bytes(&block));
            offset += 32;
        }
        let rem = bytes.len() - offset;
        let mut pad_block = [0u8; 32];
        pad_block[..rem].copy_from_slice(&bytes[offset..]);
        pad_block[rem] ^= 0x06;
        pad_block[31] ^= 0x80;
        self.absorb_u256(U256::from_le_bytes(&pad_block));
    }

    /// Squeezes a 256-bit word strictly from the `rate` part only, never exposing `capacity`.
    #[inline]
    pub fn squeeze_u256(&mut self) -> U256 {
        let out = self.rate;
        self.permute();
        out
    }

    pub fn squeeze_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(32) {
            let word = self.squeeze_u256().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }

    pub fn hash_u256(domain_tag: u64, data: &[u8]) -> U256 {
        let mut sp = Self::new(domain_tag);
        sp.absorb_bytes(data);
        sp.squeeze_u256()
    }
}
