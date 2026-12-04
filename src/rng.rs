use crate::error::{CryptoError, Result};
use crate::padic::U256;
use crate::symmetric::aeon256::AeonSponge;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Fills a buffer using the operating system's cryptographic entropy source.
pub fn os_fill_bytes(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| CryptoError::EntropyFailure)
}

/// Generates a fresh 256-bit seed from OS entropy.
pub fn os_random_u256() -> Result<U256> {
    let mut buf = [0u8; 32];
    os_fill_bytes(&mut buf)?;
    Ok(U256::from_le_bytes(&buf))
}

/// Quantum-Aperiodic CSPRNG driven purely by 2-adic Euler/Mahler transcendental sponge orbits.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct TranscendentalRng {
    sponge: AeonSponge,
}

impl TranscendentalRng {
    pub fn from_seed(seed: &[u8; 32], context_tag: u64) -> Self {
        let mut sponge = AeonSponge::new(0x524E_475F_0000_0000 ^ context_tag);
        sponge.absorb_u256(U256::from_le_bytes(seed));
        Self { sponge }
    }

    pub fn from_u256(seed: U256, context_tag: u64) -> Self {
        let mut sponge = AeonSponge::new(0x524E_475F_0000_0000 ^ context_tag);
        sponge.absorb_u256(seed);
        Self { sponge }
    }

    pub fn from_entropy() -> Result<Self> {
        let seed = os_random_u256()?;
        Ok(Self::from_u256(seed, 0x4F53_454E_5452_5059))
    }

    #[inline]
    pub fn next_u256(&mut self) -> U256 {
        self.sponge.squeeze_u256()
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.sponge.squeeze_u256().0[0]
    }

    pub fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.sponge.squeeze_bytes(dest);
    }
}
