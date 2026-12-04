use core::hint::black_box;
use core::ops::{Add, BitAnd, BitOr, BitXor, Mul, Sub};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Constant-time equality mask for `u64`: returns `1` if `a == b`, else `0`.
#[inline]
pub fn ct_eq_u64(a: u64, b: u64) -> u64 {
    let x = black_box(a ^ b);
    let nz = (x | x.wrapping_neg()) >> 63;
    nz ^ 1
}

/// Constant-time byte slice comparison: returns `true` iff lengths match and all bytes match.
#[inline]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for i in 0..a.len() {
        acc |= black_box(a[i] ^ b[i]);
    }
    acc == 0
}

/// Constant-time conditional byte copy: selects `a` if `choice == 1`, `b` if `choice == 0`.
#[inline]
pub fn ct_select_bytes_32(a: &[u8; 32], b: &[u8; 32], choice: u64) -> [u8; 32] {
    let mask = 0u8.wrapping_sub((black_box(choice) & 1) as u8);
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = b[i] ^ (mask & (a[i] ^ b[i]));
    }
    out
}

/// Exact 2-adic integer truncated modulo 2^256 (`Z_2 / 2^256 Z_2`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Debug, Hash, Serialize, Deserialize, Zeroize)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);
    pub const TWO: Self = Self([2, 0, 0, 0]);
    pub const MAX: Self = Self([u64::MAX; 4]);

    #[inline]
    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    #[inline]
    pub const fn from_u128(v: u128) -> Self {
        Self([v as u64, (v >> 64) as u64, 0, 0])
    }

    #[inline]
    pub fn from_le_bytes(bytes: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            let mut chunk = [0u8; 8];
            chunk.copy_from_slice(&bytes[i * 8..(i + 1) * 8]);
            limbs[i] = u64::from_le_bytes(chunk);
        }
        Self(limbs)
    }

    #[inline]
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&self.0[i].to_le_bytes());
        }
        out
    }

    /// Constant-time zero check returning `1` if zero, `0` otherwise.
    #[inline]
    pub fn ct_is_zero(&self) -> u64 {
        let combined = self.0[0] | self.0[1] | self.0[2] | self.0[3];
        ct_eq_u64(combined, 0)
    }

    /// Constant-time equality returning `1` if `self == rhs`, `0` otherwise.
    #[inline]
    pub fn ct_eq(&self, rhs: &Self) -> u64 {
        let diff = (self.0[0] ^ rhs.0[0])
            | (self.0[1] ^ rhs.0[1])
            | (self.0[2] ^ rhs.0[2])
            | (self.0[3] ^ rhs.0[3]);
        ct_eq_u64(diff, 0)
    }

    /// Constant-time selection: returns `a` if `choice == 1`, `b` if `choice == 0`.
    #[inline]
    pub fn ct_select(a: Self, b: Self, choice: u64) -> Self {
        let mask = 0u64.wrapping_sub(black_box(choice) & 1);
        Self([
            b.0[0] ^ (mask & (a.0[0] ^ b.0[0])),
            b.0[1] ^ (mask & (a.0[1] ^ b.0[1])),
            b.0[2] ^ (mask & (a.0[2] ^ b.0[2])),
            b.0[3] ^ (mask & (a.0[3] ^ b.0[3])),
        ])
    }

    /// Constant-time unsigned less-than comparison returning `1` if `a < b`, `0` otherwise.
    #[inline]
    pub fn ct_lt_unsigned(a: &Self, b: &Self) -> u64 {
        let mut borrow = 0u128;
        for i in 0..4 {
            let ai = black_box(a.0[i]) as u128;
            let bi = black_box(b.0[i]) as u128;
            let diff = ai.wrapping_sub(bi).wrapping_sub(borrow);
            borrow = (diff >> 127) & 1;
        }
        borrow as u64
    }

    #[inline]
    pub fn is_zero(&self) -> bool {
        self.ct_is_zero() == 1
    }

    #[inline]
    pub const fn is_odd(&self) -> bool {
        (self.0[0] & 1) == 1
    }

    #[inline]
    pub const fn bit(&self, idx: usize) -> bool {
        if idx >= 256 {
            return false;
        }
        ((self.0[idx / 64] >> (idx % 64)) & 1) == 1
    }

    #[inline]
    pub fn flip_bit(&mut self, idx: usize) {
        if idx < 256 {
            self.0[idx / 64] ^= 1u64 << (idx % 64);
        }
    }

    #[inline]
    pub const fn bit_count(&self) -> u32 {
        self.0[0].count_ones()
            + self.0[1].count_ones()
            + self.0[2].count_ones()
            + self.0[3].count_ones()
    }

    /// Constant-time wrapping addition modulo 2^256.
    #[inline]
    pub const fn wrapping_add(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        let mut i = 0;
        while i < 4 {
            let sum = (self.0[i] as u128) + (rhs.0[i] as u128) + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
            i += 1;
        }
        Self(out)
    }

    /// Constant-time wrapping subtraction modulo 2^256 (branchless borrow propagation).
    #[inline]
    pub const fn wrapping_sub(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        let mut i = 0;
        while i < 4 {
            let diff = (self.0[i] as u128)
                .wrapping_sub(rhs.0[i] as u128)
                .wrapping_sub(borrow);
            out[i] = diff as u64;
            borrow = (diff >> 127) & 1;
            i += 1;
        }
        Self(out)
    }

    #[inline]
    pub const fn wrapping_neg(self) -> Self {
        Self::ZERO.wrapping_sub(self)
    }

    /// Constant-time wrapping multiplication modulo 2^256.
    #[inline]
    pub const fn wrapping_mul(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut i = 0;
        while i < 4 {
            let mut carry = 0u128;
            let a = self.0[i] as u128;
            let mut j = 0;
            while i + j < 4 {
                let prod = a * (rhs.0[j] as u128) + (out[i + j] as u128) + carry;
                out[i + j] = prod as u64;
                carry = prod >> 64;
                j += 1;
            }
            i += 1;
        }
        Self(out)
    }

    #[inline]
    pub const fn mask_low(self, bits: usize) -> Self {
        if bits >= 256 {
            return self;
        }
        if bits == 0 {
            return Self::ZERO;
        }
        let full_limbs = bits / 64;
        let rem_bits = bits % 64;
        let mut out = [0u64; 4];
        let mut i = 0;
        while i < full_limbs {
            out[i] = self.0[i];
            i += 1;
        }
        if rem_bits > 0 {
            out[full_limbs] = self.0[full_limbs] & ((1u64 << rem_bits) - 1);
        }
        Self(out)
    }

    #[inline]
    pub const fn shl_bits(self, shift: usize) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        if shift == 0 {
            return self;
        }
        let limb_shift = shift / 64;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        let mut i = limb_shift;
        while i < 4 {
            out[i] = self.0[i - limb_shift] << bit_shift;
            if bit_shift > 0 && i > limb_shift {
                out[i] |= self.0[i - limb_shift - 1] >> (64 - bit_shift);
            }
            i += 1;
        }
        Self(out)
    }

    #[inline]
    pub const fn shr_bits(self, shift: usize) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        if shift == 0 {
            return self;
        }
        let limb_shift = shift / 64;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        let mut i = 0;
        while i < 4 - limb_shift {
            out[i] = self.0[i + limb_shift] >> bit_shift;
            if bit_shift > 0 && i + limb_shift + 1 < 4 {
                out[i] |= self.0[i + limb_shift + 1] << (64 - bit_shift);
            }
            i += 1;
        }
        Self(out)
    }

    #[inline]
    pub const fn adelic_mirror(self) -> Self {
        Self([
            self.0[3].reverse_bits(),
            self.0[2].reverse_bits(),
            self.0[1].reverse_bits(),
            self.0[0].reverse_bits(),
        ])
    }

    #[inline]
    pub const fn inv_odd(self) -> Self {
        debug_assert!(self.is_odd(), "2-adic inverse requires an odd unit");
        let x0 = (3u64.wrapping_mul(self.0[0])) ^ 2;
        let mut x = Self::from_u64(x0);
        let mut step = 0;
        while step < 6 {
            let ax = self.wrapping_mul(x);
            let two_minus_ax = Self::TWO.wrapping_sub(ax);
            x = x.wrapping_mul(two_minus_ax);
            step += 1;
        }
        x
    }

    /// Strictly branchless constant-time integer floor square root `floor(sqrt(self))`.
    pub fn isqrt(self) -> Self {
        let mut rem = Self::ZERO;
        let mut root = Self::ZERO;
        for step in (0..128).rev() {
            let shift = step * 2;
            let top2 = (self.shr_bits(shift).0[0]) & 0x3;
            rem = rem.shl_bits(2).wrapping_add(Self::from_u64(top2));
            let cand = root.shl_bits(2).wrapping_add(Self::ONE);

            let ge = Self::ct_lt_unsigned(&rem, &cand) ^ 1;
            let rem_sub = rem.wrapping_sub(cand);
            rem = Self::ct_select(rem_sub, rem, ge);

            let root_sh = root.shl_bits(1);
            let root_inc = root_sh.wrapping_add(Self::ONE);
            root = Self::ct_select(root_inc, root_sh, ge);
        }
        root
    }

    #[inline]
    pub fn lt_unsigned(a: &Self, b: &Self) -> bool {
        Self::ct_lt_unsigned(a, b) == 1
    }
}

impl Add for U256 {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        self.wrapping_add(rhs)
    }
}

impl Sub for U256 {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        self.wrapping_sub(rhs)
    }
}

impl Mul for U256 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        self.wrapping_mul(rhs)
    }
}

impl BitXor for U256 {
    type Output = Self;
    #[inline]
    fn bitxor(self, rhs: Self) -> Self {
        Self([
            self.0[0] ^ rhs.0[0],
            self.0[1] ^ rhs.0[1],
            self.0[2] ^ rhs.0[2],
            self.0[3] ^ rhs.0[3],
        ])
    }
}

impl BitAnd for U256 {
    type Output = Self;
    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self([
            self.0[0] & rhs.0[0],
            self.0[1] & rhs.0[1],
            self.0[2] & rhs.0[2],
            self.0[3] & rhs.0[3],
        ])
    }
}

impl BitOr for U256 {
    type Output = Self;
    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self([
            self.0[0] | rhs.0[0],
            self.0[1] | rhs.0[1],
            self.0[2] | rhs.0[2],
            self.0[3] | rhs.0[3],
        ])
    }
}
