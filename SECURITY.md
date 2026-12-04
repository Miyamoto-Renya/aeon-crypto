# Security Policy

## Research & Experimental Status

`aeon-crypto` is an **experimental research cryptography library** exploring 2-adic transcendental power series, Eisenstein local rings, and MPC-in-the-Head signatures over $\mathbb{Z}/2^{256}\mathbb{Z}$.

It has **not** undergone formal third-party cryptographic audit or standardization. **Do not use this library in production systems or to protect real-world sensitive data.**

## Reporting Cryptanalysis & Vulnerabilities

We warmly welcome cryptanalysis, mathematical attacks, side-channel findings, and implementation bug reports!

- **Public cryptanalysis / break attempts**: Opening a GitHub Issue or Discussion with your mathematical analysis or proof-of-concept is encouraged.
- **Private disclosure**: If you prefer responsible private disclosure before publishing, please contact the repository maintainer via GitHub Security Advisories (if enabled on the repository).

All confirmed findings and fixes will be documented and added to `tests/audit_regression.rs`.
