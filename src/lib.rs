//! # AEON Crypto (`aeon_crypto`) — Experimental 2-Adic Transcendental Cryptography
//!
//! Full-stack cryptographic library built from the ground up over 2-adic (`Z_2`)
//! transcendental power series and Adelic number theory, without finite fields (`GF(2^n)`),
//! S-Box lookup tables, finite-group discrete logarithms, or SHA/AES primitives.
//!
//! ## Provided Modules
//! - [`padic`]: Exact 256-bit 2-adic integer (`U256`) kernel, `J_256` Adelic mirror, Euler `n!` & Mahler series.
//! - [`symmetric`]: `Aeon256` block/stream cipher, `AeonSponge` XOF, and hashless `LacunarySeal` AEAD.
//! - [`integrity`]: `FulcrumOracle` (`FULCRUM-infinity`) arbitrary-precision zero-collision zoom-in verifier.
//! - [`asymmetric`]: `ZkSecretKey`/`ZkPublicKey` (`AEON-ZK Sign`), compact `MfKem256`, and pure non-linear `EbastKem`.

pub mod asymmetric;
pub mod error;
pub mod integrity;
pub mod padic;
pub mod rng;
pub mod symmetric;

pub use asymmetric::{
    EbastCiphertext, EbastKem, EbastPublicKey, EbastSecretKey, MfCiphertext, MfKem256,
    MfPublicKey, MfSecretKey, ZkPublicKey, ZkSecretKey, ZkSignature,
};
pub use error::{CryptoError, Result};
pub use integrity::{FulcrumOracle, ZoomProof};
pub use padic::U256;
pub use rng::TranscendentalRng;
pub use symmetric::{Aeon256, AeonSponge, LacunarySeal};
