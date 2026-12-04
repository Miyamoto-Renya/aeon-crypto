# `aeon-crypto`

> [!WARNING]
> **Research & Experimental Software**: This library is an **experimental cryptography research project** built on 2-adic transcendental analysis ($\mathbb{Z}_2$) and 2-adic Eisenstein local rings. It has **not** undergone formal third-party cryptanalytic audit or standardization. **Do not use this library in production environments or to protect real-world sensitive data.** Cryptanalysis, break attempts, and feedback are warmly welcome ([SECURITY.md](SECURITY.md)).

`aeon-crypto` is a full-stack experimental cryptography library written from scratch in pure Rust, based on transcendental power series over the 2-adic integer ring $\mathbb{Z}_2$ (Euler's 1760 factorial series, Mahler's 1929 scale-jump series) and the totally ramified 2-adic Eisenstein local ring $(\mathbb{Z}/2^{16}\mathbb{Z})[X]/(X^{1024}+1)$.

It uses **no** finite fields ($\mathbb{F}_{2^n}$), **no** S-Box lookup tables, **no** finite-group discrete logarithms (RSA/ECC), and **no** external standard hashes (SHA/GHASH). All core operations are deterministic, constant-time, and contain **zero floating-point (`f32`/`f64`) instructions**.

---

## Modules Overview

| Module | Source | Mathematical Foundation & Specs |
| :--- | :--- | :--- |
| **2-Adic Arithmetic & Series** | `src/padic/u256.rs`, `series.rs` | Constant-time $\bmod\ 2^{256}$ arithmetic, $\mathcal{J}_{256}$ adelic mirror involution, 258-term Euler $n!$ series, 8-stage adaptive-precision Newton reversion |
| **AEON-256 & AeonSponge** | `src/symmetric/aeon256.rs` | 10-round S-Box-free block/stream cipher; hermetic 768-bit sponge XOF (256-bit rate + 512-bit capacity, `10*1` padding) |
| **AEON-Lacunary Seal** | `src/symmetric/lacunary.rs` | 3-stratum self-authenticating SIV-AEAD via Liouville lacunary numbers (Nonce-Misuse Resistant SIV + Sponge-KDF, constant-time 192-bit division) |
| **FULCRUM-∞** | `src/integrity/fulcrum.rs` | Full 255-bit entropy lazy Mahler transcendental evaluation + Sponge-PRF dynamic zoom-in integrity oracle |
| **AEON-ZK Sign** | `src/asymmetric/zk_sign.rs` | **2-round** Dual-Mirror OWF with Davies–Meyer feed-forward (`PK = F_2(F_1(SK)) + SK`, `32 B`) + 219-round (>128-bit soundness) MPC-in-the-Head signature over $\mathbb{Z}/2^{256}\mathbb{Z}$ |
| **MF-KEM-640** | `src/asymmetric/mf_kem.rs` | Cross-radix ($\mathbb{Z}_2 \bowtie \mathbb{Z}_{524287}$) KEM ($n=640$, deterministic DFR = 0%, constant-time FO-CCA2) |
| **EBAST-KEM v2** | `src/asymmetric/ebast.rs` | Nonlinear Euler-coupled KEM over $(\mathbb{Z}/2^{16}\mathbb{Z})[X]/(X^{1024}+1)$ with dense CBD secrets & pure-integer Banach contraction (`PK = 6,176 B`, `CT = 1,664 B`) |

---

## Directory Structure

```text
aeon-crypto/
├── docs/
│   └── SPECIFICATION.md          # Full mathematical & theoretical specification
├── src/
│   ├── lib.rs                    # Public API exports
│   ├── error.rs                  # Unified error type (CryptoError)
│   ├── rng.rs                    # OS entropy wrapper & transcendental sponge CSPRNG
│   ├── padic/                    # Constant-time U256 arithmetic, Euler/Mahler 2-adic series
│   ├── symmetric/                # AEON-256, AeonSponge, AEON-Lacunary Seal
│   ├── integrity/                # FULCRUM-∞ dynamic zoom-in integrity oracle
│   └── asymmetric/               # AEON-ZK Sign, MF-KEM-640, EBAST-KEM v2
├── tests/
│   ├── suite_verification.rs     # Algebraic identities, avalanche (SAC), and integrity tests
│   ├── audit_regression.rs       # Security audit regression test suite (9 tests)
│   └── e2e_protocol.rs           # End-to-end hybrid protocol test
└── examples/
    └── full_suite_demo.rs        # Full-stack demo and benchmark
```

---

## Build & Verification

```bash
# Run all integration and security regression tests (release mode recommended)
cargo test --release

# Run the 6-module full-stack benchmark demo
cargo run --release --example full_suite_demo
```

---

## Related Work

This project explores a novel combination building upon the following lines of research:
- **2-Adic Cryptography & T-Functions**: A. Klimov & A. Shamir (*T-functions*, 2002–2005), V. Anashin (*p-adic Dynamical Systems & Ergodic Cryptography*), A. Klapper & M. Goresky (*2-adic Complexity / FCSR*, 1997)
- **MPC-in-the-Head over $\mathbb{Z}_{2^k}$**: I. Giacomelli et al. (*ZKBoo*, 2016), R. Cramer et al. (*SPD$\mathbb{Z}_{2^k}$*, 2018), L. Braun et al. (*ZK-for-$\mathbb{Z}_{2^k}$*)

## License

[MIT License](LICENSE)
